process.env.NODE_ENV = "test";
process.env.ANDROID_STATIC_API = "";
process.env.IOS_STATIC_API = "";
process.env.MOCK_PDF = "true";
import dotenv from "dotenv";
dotenv.config();
process.env.NODE_ENV = "test";
process.env.ANDROID_STATIC_API = "";
process.env.IOS_STATIC_API = "";
process.env.MOCK_PDF = "true";
if (!process.env.AWS_REGION) process.env.AWS_REGION = "ap-southeast-2";
if (!process.env.S3_BUCKET) process.env.S3_BUCKET = "cmaa-s3-islab-sydney";

import assert from "node:assert";
import http from "node:http";
import express from "express";
import { v4 as uuidv4 } from "uuid";
import guestRoutes from "../guest_routes";
import newebpayRouter, { buildTradeInfoPayload } from "../newebpay";
import { GuestJob } from "../models/GuestJob";
import { db } from "../db";
import { ArtifactVault } from "../services/artifactVault";

console.log("==================================================");
console.log(" Running Guest E2E Full Lifecycle Integration Test");
console.log("==================================================");

async function runGuestE2ETest() {
  // Set up Express app with real routes
  const app = express();
  app.use(express.json());
  app.use("/guest", guestRoutes);
  app.use("/api/newebpay", express.urlencoded({ extended: false }), newebpayRouter);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as any).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const cleanups: Array<() => Promise<void> | void> = [];

  try {
    // ─────────────────────────────────────────────────────────────────────────
    // Phase 1: Create Job
    // ─────────────────────────────────────────────────────────────────────────
    const fileHash = "e2e-hash-" + Date.now();
    const createRes = await fetch(`${baseUrl}/guest/create-job`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        analysisType: "static",
        hash: fileHash,
        fileName: "e2e-sample.apk",
      }),
    });

    assert.strictEqual(createRes.status, 200, "create-job must return 200");
    const createData = (await createRes.json()) as { jobId: string; secretKey: string };
    assert.ok(createData.jobId, "jobId must be returned");
    assert.ok(createData.secretKey, "secretKey must be returned");
    const { jobId, secretKey } = createData;

    cleanups.push(() => {
      try {
        GuestJob.delete(jobId);
      } catch (_) {}
    });

    console.log("✓ Phase 1: POST /guest/create-job created job successfully");

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 2: Upload Binary (structurally valid minimal APK ZIP archive)
    // ─────────────────────────────────────────────────────────────────────────
    const manifestName = Buffer.from("AndroidManifest.xml", "utf8");
    const manifestData = Buffer.from("<manifest/>", "utf8");
    const localHeader = Buffer.alloc(30 + manifestName.length + manifestData.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt32LE(manifestData.length, 18);
    localHeader.writeUInt32LE(manifestData.length, 22);
    localHeader.writeUInt16LE(manifestName.length, 26);
    manifestName.copy(localHeader, 30);
    manifestData.copy(localHeader, 30 + manifestName.length);
    const cdHeader = Buffer.alloc(46 + manifestName.length);
    cdHeader.writeUInt32LE(0x02014b50, 0);
    cdHeader.writeUInt16LE(20, 4);
    cdHeader.writeUInt16LE(20, 6);
    cdHeader.writeUInt32LE(manifestData.length, 20);
    cdHeader.writeUInt32LE(manifestData.length, 24);
    cdHeader.writeUInt16LE(manifestName.length, 28);
    cdHeader.writeUInt32LE(0, 42);
    manifestName.copy(cdHeader, 46);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(1, 8);
    eocd.writeUInt16LE(1, 10);
    eocd.writeUInt32LE(cdHeader.length, 12);
    eocd.writeUInt32LE(localHeader.length, 16);
    const minimalApkBuf = Buffer.concat([localHeader, cdHeader, eocd]);
    const blob = new Blob([minimalApkBuf]);

    const formData = new FormData();
    formData.append("file", blob, "e2e-sample.apk");
    formData.append("jobId", jobId);
    formData.append("fileType", "apk");
    formData.append("analysisType", "static");

    const uploadRes = await fetch(`${baseUrl}/guest/upload`, {
      method: "POST",
      headers: {
        "x-guest-secret": secretKey,
      },
      body: formData,
    });

    assert.strictEqual(uploadRes.status, 200, "upload must return 200");
    const uploadData = (await uploadRes.json()) as { success: boolean; status: string };
    assert.strictEqual(uploadData.success, true);
    assert.strictEqual(uploadData.status, "uploaded", "Pay-before-analysis must stop at 'uploaded' before payment");
    console.log("✓ Phase 2: POST /guest/upload accepted valid binary and queued for payment (no free analysis)");

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 3: Unpaid Guard (No analysis & no retry before payment)
    // ─────────────────────────────────────────────────────────────────────────
    const prePayStatusRes = await fetch(`${baseUrl}/guest/job-status/${jobId}`, {
      headers: { "x-guest-secret": secretKey },
    });
    assert.strictEqual(prePayStatusRes.status, 200);
    const prePayStatus = (await prePayStatusRes.json()) as any;
    assert.strictEqual(prePayStatus.status, "uploaded", "Job must remain 'uploaded' until paid");
    assert.strictEqual(prePayStatus.isPaid, false, "Job must initially be unpaid");
    assert.strictEqual(
      prePayStatus.downloadToken,
      undefined,
      "downloadToken must remain hidden for unpaid job (IDOR protection)"
    );

    const unpaidRetryRes = await fetch(`${baseUrl}/guest/retry`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-guest-secret": secretKey },
      body: JSON.stringify({ jobId }),
    });
    assert.strictEqual(unpaidRetryRes.status, 402, "Unpaid retry must be blocked with 402 Payment Required");
    console.log("✓ Phase 3: Verified unpaid job waits at 'uploaded' and blocks retry with 402");

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 4: Strict Unpaid Download Protection (402 Payment Required)
    // ─────────────────────────────────────────────────────────────────────────
    // Assign a temporary token to the unpaid job in DB to verify route enforcement
    const tempUnpaidToken = "unpaid-token-" + Date.now();
    GuestJob.update(jobId, { downloadToken: tempUnpaidToken });

    const unpaidDownloadRes = await fetch(`${baseUrl}/guest/report/${tempUnpaidToken}`, {
      headers: { "x-guest-secret": secretKey },
    });
    assert.strictEqual(
      unpaidDownloadRes.status,
      402,
      "Unpaid report download must be blocked with 402 Payment Required"
    );
    console.log("✓ Phase 4: GET /guest/report/:token strictly blocked unpaid download with 402");

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 5: Payment Checkout -> Triggers Background Analysis -> Completion
    // ─────────────────────────────────────────────────────────────────────────
    const checkoutRes = await fetch(`${baseUrl}/api/newebpay/guest-checkout`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-guest-secret": secretKey,
      },
      body: JSON.stringify({ jobId, receiptEmail: "visitor@example.com" }),
    });

    assert.strictEqual(checkoutRes.status, 200, "guest-checkout must return 200");
    const checkoutData = (await checkoutRes.json()) as any;
    assert.ok(checkoutData.downloadToken, "downloadToken must be issued upon payment");
    const token = checkoutData.downloadToken;

    let jobStatus: any = null;
    for (let i = 0; i < 30; i++) {
      const statusRes = await fetch(`${baseUrl}/guest/job-status/${jobId}`, {
        headers: { "x-guest-secret": secretKey },
      });
      assert.strictEqual(statusRes.status, 200);
      jobStatus = await statusRes.json();
      if (jobStatus.status === "done" || jobStatus.status === "error") {
        break;
      }
      await new Promise((r) => setTimeout(r, 200));
    }

    assert.strictEqual(jobStatus.status, "done", "Post-payment analysis must complete with status 'done'");
    assert.strictEqual(jobStatus.isPaid, true, "Job must now be marked as isPaid: true");
    assert.ok(jobStatus.summaryPreview, "summaryPreview must be generated");
    assert.strictEqual(
      jobStatus.downloadToken,
      token,
      "downloadToken must now be revealed to authenticated visitor"
    );
    console.log("✓ Phase 5: Payment unlocked job, triggered analysis, and completed with 'done'");

    // Phase 5b: Verify paid retry only allowed when status === 'error'
    const nonErrorRetryRes = await fetch(`${baseUrl}/guest/retry`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-guest-secret": secretKey },
      body: JSON.stringify({ jobId }),
    });
    assert.strictEqual(nonErrorRetryRes.status, 400, "Retry on completed 'done' job must return 400");

    GuestJob.update(jobId, { status: "error" });
    const paidRetryRes = await fetch(`${baseUrl}/guest/retry`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-guest-secret": secretKey },
      body: JSON.stringify({ jobId }),
    });
    assert.strictEqual(paidRetryRes.status, 200, "Paid failed job retry must succeed with 200");
    for (let i = 0; i < 30; i++) {
      const statusRes = await fetch(`${baseUrl}/guest/job-status/${jobId}`, {
        headers: { "x-guest-secret": secretKey },
      });
      jobStatus = await statusRes.json();
      if (jobStatus.status === "done" || jobStatus.status === "error") break;
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.strictEqual(jobStatus.status, "done", "Retried paid analysis must complete with 'done'");
    console.log("✓ Phase 5b: Paid guest retry (POST /guest/retry) verified");

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 6: Paid Report Download & Quota Enforcement (5 downloads limit)
    // ─────────────────────────────────────────────────────────────────────────
    for (let count = 1; count <= 5; count++) {
      const dlRes = await fetch(`${baseUrl}/guest/report/${token}?json=true`, {
        headers: { "x-guest-secret": secretKey },
      });
      assert.strictEqual(
        dlRes.status,
        200,
        `Download #${count} must succeed with 200`
      );
      const dlData = (await dlRes.json()) as any;
      assert.ok(dlData.url, "Presigned download URL must be present");
      assert.strictEqual(dlData.expiresIn, 60, "Expiration must be 60 seconds");
    }

    // 6th download must be rejected with 403 (Quota exceeded)
    const exhaustedRes = await fetch(`${baseUrl}/guest/report/${token}?json=true`, {
      headers: { "x-guest-secret": secretKey },
    });
    assert.strictEqual(
      exhaustedRes.status,
      403,
      "6th download attempt must be rejected with 403 (quota exhausted)"
    );
    console.log("✓ Phase 6: GET /guest/report/:token permitted exactly 5 downloads then enforced 403 quota lock");

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 7: Discard Job Guard (Paid blocked with 409) & Unpaid Cooldown
    // ─────────────────────────────────────────────────────────────────────────
    const paidDiscardRes = await fetch(`${baseUrl}/guest/discard-job`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-guest-secret": secretKey,
      },
      body: JSON.stringify({ jobId, secretKey }),
    });
    assert.strictEqual(paidDiscardRes.status, 409, "Paid job must not be discardable (409 Conflict)");

    const unpaidDiscardJobId = uuidv4();
    const unpaidDiscardSecret = uuidv4();
    GuestJob.create({
      jobId: unpaidDiscardJobId,
      secretKey: unpaidDiscardSecret,
      filename: "unpaid-discard.apk",
      fileHash: "f".repeat(64),
      analysisType: "static",
      status: "uploaded",
    });
    cleanups.push(() => {
      try {
        GuestJob.delete(unpaidDiscardJobId);
      } catch {}
    });

    const discardRes = await fetch(`${baseUrl}/guest/discard-job`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-guest-secret": unpaidDiscardSecret,
      },
      body: JSON.stringify({ jobId: unpaidDiscardJobId, secretKey: unpaidDiscardSecret }),
    });

    assert.strictEqual(discardRes.status, 200, "Unpaid uploaded discard-job must return 200");
    const discardData = (await discardRes.json()) as any;
    assert.strictEqual(discardData.success, true);
    assert.strictEqual(discardData.cooldownSeconds, 600);

    const discardedJob = GuestJob.findByJobId(unpaidDiscardJobId);
    assert.strictEqual(discardedJob?.status, "expired", "Job status must transition to 'expired'");
    assert.strictEqual(discardedJob?.uploadPath, null, "uploadPath must be cleared");
    assert.strictEqual(discardedJob?.reportPath, null, "reportPath must be cleared");

    console.log("✓ Phase 7: POST /guest/discard-job blocked paid discard (409) and purged unpaid job with cooldown");

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 8: Incognito / Cross-Browser Recovery via downloadToken
    // ─────────────────────────────────────────────────────────────────────────
    const incognitoJobId = uuidv4();
    const incognitoSecret = uuidv4();
    const incognitoToken = uuidv4();

    GuestJob.create({
      jobId: incognitoJobId,
      secretKey: incognitoSecret,
      filename: "incognito-app.apk",
      fileHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      analysisType: "static",
      status: "done",
    });

    await ArtifactVault.storeCompletedReport(
      {
        role: "guest",
        jobId: incognitoJobId,
        analysisType: "static",
        filename: "incognito-app.apk",
      },
      { summary: { high: 1, medium: 2, low: 3, score: 85 } },
      { allowDummyPdfFallback: true }
    );

    GuestJob.update(incognitoJobId, {
      isPaid: 1,
      downloadToken: incognitoToken,
      reportPath: `guest/reports/${incognitoJobId}.pdf`,
      summaryPreview: JSON.stringify({ high: 1, medium: 2, low: 3, score: 85 }),
    });

    cleanups.push(async () => {
      await ArtifactVault.purgeAllJobArtifacts({
        role: "guest",
        jobId: incognitoJobId,
        analysisType: "static",
        existingReportPath: `guest/reports/${incognitoJobId}.pdf`,
      });
      db.prepare("DELETE FROM guest_jobs WHERE job_id = ?").run(incognitoJobId);
    });

    // 8a. Incognito visitor calls job-status with NO x-guest-secret header, ONLY ?token=<token>
    const incognitoStatusRes = await fetch(
      `${baseUrl}/guest/job-status/${incognitoJobId}?token=${incognitoToken}`
    );
    assert.strictEqual(incognitoStatusRes.status, 200, "Incognito job-status must return 200");
    const incognitoStatusData = (await incognitoStatusRes.json()) as any;
    assert.strictEqual(incognitoStatusData.isPaid, true, "Job must be marked isPaid: true");
    assert.strictEqual(incognitoStatusData.downloadToken, incognitoToken, "Job must return matching downloadToken");
    assert.strictEqual(
      incognitoStatusData.secretKey,
      undefined,
      "Response MUST NOT leak secretKey when queried via downloadToken (Shannon AUTHZ-VULN-01)"
    );

    // 8b. Incognito visitor downloads report with NO x-guest-secret header, using URL :token
    const incognitoReportRes = await fetch(
      `${baseUrl}/guest/report/${incognitoToken}?json=true`
    );
    assert.strictEqual(incognitoReportRes.status, 200, "Incognito report download must return 200");
    const incognitoReportData = (await incognitoReportRes.json()) as any;
    assert.ok(incognitoReportData.url, "Must successfully receive report presigned URL");
    console.log("✓ Phase 8: Cross-browser / incognito token-only status recovery and report download verified");

    console.log("==================================================");
    console.log(" All Guest E2E Lifecycle Tests Passed (8/8) ✅");
    console.log("==================================================");
  } finally {
    for (const cleanup of cleanups) {
      try {
        await cleanup();
      } catch (_) {}
    }
    server.close();
  }
}

runGuestE2ETest().catch((err) => {
  console.error("Guest E2E Test Failed ❌:", err);
  process.exit(1);
});
