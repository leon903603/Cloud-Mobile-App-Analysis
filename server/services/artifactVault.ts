import fs from "fs";
import {
  putFile,
  putJson,
  putObject,
  objectExists,
  getPresignedDownloadUrl,
  purgeObjectAllVersions,
} from "../s3";
import { renderReportPdf } from "../pdf";

export type ReportLanguage = "zh-TW" | "en";
export type AnalysisKind = "static" | "dynamic";

export type ArtifactScope =
  | {
      role: "member";
      uid: string;
      hash: string;
      analysisType: AnalysisKind;
      filename: string;
      existingFilePath?: string | null;
      existingReportPath?: string | null;
    }
  | {
      role: "guest";
      jobId: string;
      analysisType: AnalysisKind;
      filename?: string;
      fileType?: "apk" | "ipa" | null;
      existingUploadPath?: string | null;
      existingReportPath?: string | null;
    };

export type DownloadReportError =
  | "report_json_missing"
  | "pdf_generation_failed"
  | "report_file_missing"
  | "quota_exceeded"
  | "pdf_not_available";

// iOS dynamic PDFs come only from the Mac (AutoDetect, zh-TW); the PDF Lambda
// renders Android dynamic reports, so it must never be asked to fill one in.
export function isIosDynamicScope(scope: ArtifactScope): boolean {
  if (scope.analysisType !== "dynamic") return false;
  if (scope.role === "guest" && scope.fileType === "ipa") return true;
  return (scope.filename || "").toLowerCase().endsWith(".ipa");
}

export type DownloadReportResult =
  | { ok: true; url: string; expiresIn: number; targetKey: string }
  | { ok: false; code: DownloadReportError; message: string };

export class InvalidBinaryError extends Error {
  code = "invalid_file_format";
  constructor(message: string = "Invalid file format: must be a valid APK or IPA package (ZIP header PK\\x03\\x04 required).") {
    super(message);
    this.name = "InvalidBinaryError";
  }
}

const DUMMY_PDF_BUFFER = Buffer.from(
  "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>startxref\n0\n%%EOF"
);

const PREGENERATED_PDF_MAX_BYTES = 10 * 1024 * 1024;

/**
 * Decode a PDF handed over by an analysis host (base64). Anything that is not a
 * PDF, or is oversized, is dropped so the caller falls back to Lambda rendering.
 */
export function decodePregeneratedPdf(b64: string | null | undefined, label: string): Buffer | null {
  if (!b64 || typeof b64 !== "string") return null;
  const buf = Buffer.from(b64, "base64");
  if (buf.length > PREGENERATED_PDF_MAX_BYTES || buf.subarray(0, 5).toString("latin1") !== "%PDF-") {
    console.warn(`[ArtifactVault] Ignoring pre-generated ${label} PDF: not a PDF or too large (${buf.length} bytes)`);
    return null;
  }
  return buf;
}

export interface ArtifactVaultPort {
  resolveBasePaths(scope: ArtifactScope): {
    uploadKey: string;
    reportJsonKey: string;
    pdfKeyZh: string;
    pdfKeyEn: string;
    legacyPdfKey: string;
  };

  initializePendingReport(scope: ArtifactScope): Promise<string>;

  ingestUploadedBinary(
    scope: ArtifactScope,
    localTempFilePath: string
  ): Promise<{ uploadKey: string; reportJsonKey: string }>;

  storeCompletedReport(
    scope: ArtifactScope,
    reportData: unknown,
    opts?: {
      pregeneratedZhPdfBase64?: string | null;
      pregeneratedEnPdfBase64?: string | null;
      allowDummyPdfFallback?: boolean;
    }
  ): Promise<{ reportJsonKey: string; pdfKeyZh: string; pdfKeyEn: string }>;

  acquireReportDownloadUrl(params: {
    scope: ArtifactScope;
    lang?: ReportLanguage;
    consumeDownloadQuota: () => boolean;
  }): Promise<DownloadReportResult>;

  purgeArtifacts(
    scope: ArtifactScope,
    opts?: { includeBinary?: boolean }
  ): Promise<{ purgedKeys: string[] }>;
}

async function validateMobilePackageArchive(
  filePath: string,
  expectedKind: "apk" | "ipa"
): Promise<void> {
  const MAX_CD_BYTES = 32 * 1024 * 1024; // 32 MB safety cap for Central Directory
  const fd = await fs.promises.open(filePath, "r");
  try {
    const { size } = await fd.stat();
    if (size < 22) {
      throw new InvalidBinaryError();
    }

    // 1. Validate ZIP local file header magic bytes (PK\x03\x04)
    const header = Buffer.alloc(4);
    await fd.read(header, 0, 4, 0);
    if (
      header[0] !== 0x50 ||
      header[1] !== 0x4b ||
      header[2] !== 0x03 ||
      header[3] !== 0x04
    ) {
      throw new InvalidBinaryError();
    }

    // 2. Locate End of Central Directory (EOCD) within the last 65,557 bytes
    const tailLen = Math.min(size, 65557);
    const tailOffset = size - tailLen;
    const tail = Buffer.alloc(tailLen);
    await fd.read(tail, 0, tailLen, tailOffset);

    let eocdPos = -1;
    for (let i = tailLen - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === 0x06054b50) {
        const commentLen = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLen === tailLen) {
          eocdPos = i;
          break;
        }
      }
    }
    if (eocdPos === -1) {
      throw new InvalidBinaryError(
        "Invalid file format: archive is missing a valid ZIP End of Central Directory."
      );
    }

    let cdSize = tail.readUInt32LE(eocdPos + 12);
    let cdOffset = tail.readUInt32LE(eocdPos + 16);

    // Handle ZIP64 EOCD if standard fields are sentinel 0xffffffff
    if (cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      const locatorPos = eocdPos - 20;
      if (locatorPos < 0 || tail.readUInt32LE(locatorPos) !== 0x07064b50) {
        throw new InvalidBinaryError("Invalid file format: malformed ZIP64 locator.");
      }
      const zip64EocdOffset = Number(tail.readBigUInt64LE(locatorPos + 8));
      if (zip64EocdOffset < 0 || zip64EocdOffset + 56 > size) {
        throw new InvalidBinaryError("Invalid file format: out-of-range ZIP64 EOCD.");
      }
      const z64 = Buffer.alloc(56);
      await fd.read(z64, 0, 56, zip64EocdOffset);
      if (z64.readUInt32LE(0) !== 0x06064b50) {
        throw new InvalidBinaryError("Invalid file format: invalid ZIP64 EOCD signature.");
      }
      cdSize = Number(z64.readBigUInt64LE(40));
      cdOffset = Number(z64.readBigUInt64LE(48));
    }

    if (cdSize <= 0 || cdSize > MAX_CD_BYTES || cdOffset < 0 || cdOffset + cdSize > size) {
      throw new InvalidBinaryError(
        "Invalid file format: corrupt or out-of-bounds ZIP Central Directory."
      );
    }

    // 3. Parse Central Directory entries to verify required mobile package markers
    const cdBuf = Buffer.alloc(cdSize);
    await fd.read(cdBuf, 0, cdSize, cdOffset);

    let pos = 0;
    let foundRequiredMarker = false;
    while (pos + 46 <= cdBuf.length) {
      if (cdBuf.readUInt32LE(pos) !== 0x02014b50) {
        throw new InvalidBinaryError(
          "Invalid file format: corrupt ZIP Central Directory entry."
        );
      }
      const nameLen = cdBuf.readUInt16LE(pos + 28);
      const extraLen = cdBuf.readUInt16LE(pos + 30);
      const commentLen = cdBuf.readUInt16LE(pos + 32);
      const nextPos = pos + 46 + nameLen + extraLen + commentLen;
      if (nextPos > cdBuf.length) {
        throw new InvalidBinaryError(
          "Invalid file format: truncated ZIP Central Directory entry."
        );
      }
      const entryName = cdBuf.toString("utf8", pos + 46, pos + 46 + nameLen);
      if (expectedKind === "apk" && entryName === "AndroidManifest.xml") {
        foundRequiredMarker = true;
        break;
      }
      if (
        expectedKind === "ipa" &&
        entryName.startsWith("Payload/") &&
        entryName.includes(".app/")
      ) {
        foundRequiredMarker = true;
        break;
      }
      pos = nextPos;
    }

    if (!foundRequiredMarker) {
      throw new InvalidBinaryError(
        expectedKind === "apk"
          ? "Invalid file format: APK archive must contain AndroidManifest.xml."
          : "Invalid file format: IPA archive must contain a Payload/*.app/ bundle."
      );
    }
  } finally {
    await fd.close();
  }
}

class ArtifactVaultService implements ArtifactVaultPort {
  resolveBasePaths(scope: ArtifactScope) {
    if (scope.role === "member") {
      const uploadKey =
        scope.existingFilePath ||
        `uploads/${scope.uid}/${scope.hash}/${scope.filename}`;
      const reportJsonKey =
        scope.existingReportPath ||
        `reports/${scope.uid}/${scope.hash}/${scope.analysisType}.json`;
      const pdfKeyZh = reportJsonKey.replace(/\.json$/, "_zh.pdf");
      const pdfKeyEn = reportJsonKey.replace(/\.json$/, "_en.pdf");
      const legacyPdfKey = reportJsonKey.replace(/\.json$/, ".pdf");
      return { uploadKey, reportJsonKey, pdfKeyZh, pdfKeyEn, legacyPdfKey };
    } else {
      const ext = scope.fileType || (scope.filename?.endsWith(".ipa") ? "ipa" : "apk");
      const uploadKey =
        scope.existingUploadPath || `guest/uploads/${scope.jobId}.${ext}`;
      const reportJsonKey =
        scope.existingReportPath?.replace(/\.pdf$/, ".json") ||
        `guest/reports/${scope.jobId}.json`;
      const pdfKeyZh = `guest/reports/${scope.jobId}_zh.pdf`;
      const pdfKeyEn = `guest/reports/${scope.jobId}_en.pdf`;
      const legacyPdfKey = `guest/reports/${scope.jobId}.pdf`;
      return { uploadKey, reportJsonKey, pdfKeyZh, pdfKeyEn, legacyPdfKey };
    }
  }

  async ingestUploadedBinary(
    scope: ArtifactScope,
    localTempFilePath: string
  ): Promise<{ uploadKey: string; reportJsonKey: string }> {
    const paths = this.resolveBasePaths(scope);
    const expectedKind: "apk" | "ipa" =
      scope.role === "guest"
        ? scope.fileType === "ipa" || (scope.filename || "").toLowerCase().endsWith(".ipa")
          ? "ipa"
          : "apk"
        : scope.filename.toLowerCase().endsWith(".ipa")
          ? "ipa"
          : "apk";
    try {
      await validateMobilePackageArchive(localTempFilePath, expectedKind);

      await putFile(paths.uploadKey, localTempFilePath);
      return { uploadKey: paths.uploadKey, reportJsonKey: paths.reportJsonKey };
    } finally {
      await fs.promises.unlink(localTempFilePath).catch(() => {});
    }
  }

  async initializePendingReport(scope: ArtifactScope): Promise<string> {
    const paths = this.resolveBasePaths(scope);
    await putJson(paths.reportJsonKey, { status: "pending" });
    return paths.reportJsonKey;
  }

  async storeCompletedReport(
    scope: ArtifactScope,
    reportData: unknown,
    opts?: {
      pregeneratedZhPdfBase64?: string | null;
      pregeneratedEnPdfBase64?: string | null;
      allowDummyPdfFallback?: boolean;
    }
  ): Promise<{ reportJsonKey: string; pdfKeyZh: string; pdfKeyEn: string }> {
    const paths = this.resolveBasePaths(scope);

    // 1. Save parsed JSON report
    await putJson(paths.reportJsonKey, reportData);

    const filenameBase = (scope.filename || "security-report").replace(/\.[^/.]+$/, "");
    const pdfType = scope.analysisType === "dynamic" ? "android-dynamic" : "static";

    // 2. If a pre-generated Chinese PDF was supplied (e.g. from an external runner), store it without calling Lambda
    const zhPdf = decodePregeneratedPdf(opts?.pregeneratedZhPdfBase64, "zh-TW");
    if (zhPdf) {
      try {
        await Promise.all([
          putObject(paths.pdfKeyZh, zhPdf, "application/pdf"),
          putObject(paths.legacyPdfKey, zhPdf, "application/pdf").catch(() => {}),
        ]);
        console.log(`[ArtifactVault] Fast Path: Saved pre-generated PDF to S3 (${zhPdf.length} bytes)`);
      } catch (err) {
        console.error(`[ArtifactVault] Error saving pregenerated PDF:`, err);
      }
    }

    // 3. English PDF: save pre-generated PDF directly (e.g. Android dynamic EC2 / iOS static), else render via Lambda
    const enPdf = decodePregeneratedPdf(opts?.pregeneratedEnPdfBase64, "en");
    if (enPdf) {
      await putObject(paths.pdfKeyEn, enPdf, "application/pdf");
      console.log(`[ArtifactVault] Fast Path: Saved pre-generated English PDF to S3 (${enPdf.length} bytes)`);
    } else if (isIosDynamicScope(scope)) {
      if (!zhPdf && !opts?.allowDummyPdfFallback) {
        throw new Error("iOS dynamic report arrived without its PDF");
      }
    } else {
      try {
        const enRes = await renderReportPdf({
          reportKey: paths.reportJsonKey,
          filename: `${filenameBase}-en.pdf`,
          type: pdfType,
          lang: "en",
          outputKey: paths.pdfKeyEn,
        });
        if (!enRes.ok) {
          if (opts?.allowDummyPdfFallback) {
            await putObject(paths.pdfKeyEn, DUMMY_PDF_BUFFER, "application/pdf").catch(() => {});
          } else {
            throw new Error(`Failed to generate English PDF report: ${enRes.error}`);
          }
        }
      } catch (err) {
        if (opts?.allowDummyPdfFallback) {
          console.warn(`[ArtifactVault] Warning generating English PDF:`, err);
          await putObject(paths.pdfKeyEn, DUMMY_PDF_BUFFER, "application/pdf").catch(() => {});
        } else {
          console.error(`[ArtifactVault] Error generating English PDF:`, err);
          throw err;
        }
      }
    }

    return {
      reportJsonKey: paths.reportJsonKey,
      pdfKeyZh: paths.pdfKeyZh,
      pdfKeyEn: paths.pdfKeyEn,
    };
  }

  async acquireReportDownloadUrl(params: {
    scope: ArtifactScope;
    lang?: ReportLanguage;
    consumeDownloadQuota: () => boolean;
  }): Promise<DownloadReportResult> {
    const { scope, lang, consumeDownloadQuota } = params;
    const paths = this.resolveBasePaths(scope);
    const targetLang: ReportLanguage = lang === "zh-TW" ? "zh-TW" : "en";
    const cleanFilename = (scope.filename || "security-report").replace(/\.[^/.]+$/, "");
    const downloadFilename = `${cleanFilename}-${scope.analysisType}-${targetLang === "en" ? "en" : "zh"}.pdf`;

    let effectiveKey = "";

    // 1. Check existing cached files on S3 (prioritize English _en.pdf, fallback universally to existing _zh.pdf / .pdf)
    if (targetLang === "en" && (await objectExists(paths.pdfKeyEn))) {
      effectiveKey = paths.pdfKeyEn;
    } else if (await objectExists(paths.pdfKeyZh)) {
      effectiveKey = paths.pdfKeyZh;
    } else if (await objectExists(paths.legacyPdfKey)) {
      effectiveKey = paths.legacyPdfKey;
    }

    if (!effectiveKey && isIosDynamicScope(scope)) {
      return {
        ok: false,
        code: "pdf_not_available",
        message: "Report PDF is not available yet for iOS dynamic analysis.",
      };
    }

    // 2. On-demand rendering fallback if PDF is missing
    if (!effectiveKey) {
      const hasJson = await objectExists(paths.reportJsonKey);
      if (!hasJson) {
        return {
          ok: false,
          code: "report_json_missing",
          message: "Report JSON missing on storage",
        };
      }

      const targetKey = targetLang === "en" ? paths.pdfKeyEn : paths.pdfKeyZh;
      const pdfType = scope.analysisType === "dynamic" ? "android-dynamic" : "static";
      const renderRes = await renderReportPdf({
        reportKey: paths.reportJsonKey,
        filename: downloadFilename,
        type: pdfType,
        lang: targetLang,
        outputKey: targetKey,
      });

      if (!renderRes.ok) {
        return {
          ok: false,
          code: "pdf_generation_failed",
          message: `PDF rendering failed: ${renderRes.error}`,
        };
      }
      effectiveKey = targetKey;
    }

    // 3. Quota Safety Guard: Ensure S3 object truly exists before consuming quota
    const exists = await objectExists(effectiveKey);
    if (!exists) {
      return {
        ok: false,
        code: "report_file_missing",
        message: "Generated report file not found on storage",
      };
    }

    // 4. Atomic quota deduction
    const quotaGranted = consumeDownloadQuota();
    if (!quotaGranted) {
      return {
        ok: false,
        code: "quota_exceeded",
        message: "Download quota exhausted (max 5 downloads).",
      };
    }

    // 5. Generate ephemeral 60s Presigned URL
    const url = await getPresignedDownloadUrl(effectiveKey, downloadFilename, 60);
    return {
      ok: true,
      url,
      expiresIn: 60,
      targetKey: effectiveKey,
    };
  }

  async purgeArtifacts(
    scope: ArtifactScope,
    opts?: { includeBinary?: boolean }
  ): Promise<{ purgedKeys: string[] }> {
    const paths = this.resolveBasePaths(scope);
    const keys = new Set<string>();

    if (opts?.includeBinary !== false) {
      keys.add(paths.uploadKey);
      if (scope.role === "guest") {
        keys.add(`guest/uploads/${scope.jobId}.apk`);
        keys.add(`guest/uploads/${scope.jobId}.ipa`);
      }
    }

    keys.add(paths.reportJsonKey);
    keys.add(paths.pdfKeyZh);
    keys.add(paths.pdfKeyEn);
    keys.add(paths.legacyPdfKey);

    const purgedKeys = Array.from(keys);
    for (const key of purgedKeys) {
      await purgeObjectAllVersions(key).catch((err) => {
        console.warn(`[ArtifactVault] Warning purging S3 key ${key}:`, err?.message ?? err);
      });
    }

    return { purgedKeys };
  }

  purgeAllJobArtifacts = this.purgeArtifacts.bind(this);
}

export const ArtifactVault = new ArtifactVaultService();
