import { db } from "../db";
import { unseal, sealingAvailable } from "../secretbox";

export type AnalysisType = "static" | "dynamic";
export type FileType = "apk" | "ipa";
export type JobStatus = "pending" | "uploaded" | "analyzing" | "done" | "error" | "expired";

export interface GuestJobRow {
  jobId: string;
  analysisType: AnalysisType;
  fileHash: string;
  fileType: FileType | null;
  filename: string | null;
  uploadPath: string | null;
  reportPath: string | null;
  status: JobStatus;
  downloadToken: string | null;
  downloadsRemaining: number;
  createdAt: string; // ISO 8601
  expiresAt: string; // ISO 8601
  isPaid: number;    // 0 = unpaid, 1 = paid & unlocked
  paidAt: string | null;
  summaryPreview: string | null; // JSON string with { high, medium, low, score }
  secretKey: string | null;
  appUsername: string | null;
  appPassword: string | null;
  discardedAt?: string | null;
}

const GUEST_JOB_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const insertStmt = db.prepare(`
  INSERT INTO guest_jobs (jobId, analysisType, fileHash, filename, status, expiresAt, secretKey, appUsername, appPassword, isPaid)
  VALUES (@jobId, @analysisType, @fileHash, @filename, @status, @expiresAt, @secretKey, @appUsername, @appPassword, 0)
`);
const findByJobIdStmt = db.prepare("SELECT * FROM guest_jobs WHERE jobId = ?");
const findByTokenStmt = db.prepare("SELECT * FROM guest_jobs WHERE downloadToken = ?");

export const GuestJob = {
  create(data: {
    jobId: string;
    analysisType: AnalysisType;
    fileHash: string;
    filename: string | null;
    status: JobStatus;
    secretKey?: string | null;
    appUsername?: string | null;
    appPassword?: string | null;
  }): void {
    insertStmt.run({
      ...data,
      secretKey: data.secretKey ?? null,
      appUsername: data.appUsername ?? null,
      appPassword: data.appPassword ?? null,
      expiresAt: new Date(Date.now() + GUEST_JOB_TTL_MS).toISOString(),
    });
  },

  findByJobId(jobId: string): GuestJobRow | undefined {
    return findByJobIdStmt.get(jobId) as GuestJobRow | undefined;
  },

  findByToken(token: string): GuestJobRow | undefined {
    return findByTokenStmt.get(token) as GuestJobRow | undefined;
  },

  findActiveJobs(): GuestJobRow[] {
    return db.prepare("SELECT * FROM guest_jobs WHERE status != 'expired'").all() as GuestJobRow[];
  },

  update(jobId: string, patch: Partial<GuestJobRow> | Record<string, any>): void {
    const keys = Object.keys(patch) as (keyof typeof patch)[];
    if (keys.length === 0) return;
    db.prepare(`UPDATE guest_jobs SET ${keys.map((k) => `${k} = ?`).join(", ")} WHERE jobId = ?`)
      .run(...keys.map((k) => typeof patch[k] === "boolean" ? (patch[k] ? 1 : 0) : patch[k]), jobId);
  },

  decrementDownloadsRemaining(jobId: string): boolean {
    const res = db
      .prepare(
        "UPDATE guest_jobs SET downloadsRemaining = downloadsRemaining - 1 WHERE jobId = ? AND downloadsRemaining > 0"
      )
      .run(jobId);
    return res.changes > 0;
  },

  /**
   * Atomically mark a guest job as paid and claim it for analysis if it is in
   * `uploaded` state, preventing orphan paid-but-unstarted jobs on crash.
   */
  unlockAndClaimPaidAnalysis(jobId: string, downloadToken: string, paidAt: string): boolean {
    const tx = db.transaction(() => {
      db.prepare(
        "UPDATE guest_jobs SET isPaid = 1, downloadToken = ?, downloadsRemaining = 5, paidAt = ? WHERE jobId = ?"
      ).run(downloadToken, paidAt, jobId);

      const claimed = db
        .prepare(
          "UPDATE guest_jobs SET status = 'analyzing' WHERE jobId = ? AND isPaid = 1 AND status = 'uploaded'"
        )
        .run(jobId);

      return claimed.changes === 1;
    });
    return tx();
  },

  /** Atomically claim a paid `uploaded` job to start analysis (prevents duplicate dispatch). */
  claimForPaidAnalysis(jobId: string): boolean {
    const res = db
      .prepare(
        "UPDATE guest_jobs SET status = 'analyzing' WHERE jobId = ? AND isPaid = 1 AND status = 'uploaded'"
      )
      .run(jobId);
    return res.changes === 1;
  },

  /** Atomically reset a paid `error` job back to `analyzing` for retry (prevents TOCTOU races). */
  retryPaidFailed(jobId: string): boolean {
    const res = db
      .prepare(
        "UPDATE guest_jobs SET status = 'analyzing' WHERE jobId = ? AND isPaid = 1 AND status = 'error'"
      )
      .run(jobId);
    return res.changes === 1;
  },

  delete(jobId: string): void {
    db.prepare("DELETE FROM guest_jobs WHERE jobId = ?").run(jobId);
  },

  revealCredentials(job: GuestJobRow): { username: string; password: string } | null {
    if (!job.appUsername || !job.appPassword) return null;
    let pwd = job.appPassword;
    try {
      if (sealingAvailable() && pwd.startsWith("v1.")) {
        pwd = unseal(pwd);
      }
    } catch {
      // Fallback to raw pwd
    }
    return { username: job.appUsername, password: pwd };
  },
};
