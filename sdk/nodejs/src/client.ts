import crypto from "node:crypto";

export interface SyncClientOptions {
  baseUrl: string;
  csrfToken?: string;
  sessionCookie?: string;
  maxRetries?: number;
}

/**
 * Resilient REST API client for TIME-SWAP web & cloud sync endpoints.
 * Supports resumable chunk upload with exponential backoff and SHA-256 verification.
 */
export class TimeSwapRestClient {
  private readonly baseUrl: string;
  private readonly csrfToken?: string;
  private readonly sessionCookie?: string;
  private readonly maxRetries: number;

  constructor(opts: SyncClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/$/, "");
    this.csrfToken = opts.csrfToken;
    this.sessionCookie = opts.sessionCookie;
    this.maxRetries = opts.maxRetries ?? 4;
  }

  async uploadChunkIdempotent(containerId: string, chunkPath: string, payload: Buffer): Promise<{ ok: boolean; sha256: string }> {
    const sha256 = crypto.createHash("sha256").update(payload).digest("hex");
    let attempt = 0;
    while (true) {
      try {
        const headers: Record<string, string> = {
          "Content-Type": "application/octet-stream",
          "X-Chunk-Path": chunkPath,
          "X-Chunk-Sha256": sha256,
        };
        if (this.csrfToken) headers["X-CSRF-Token"] = this.csrfToken;
        if (this.sessionCookie) headers["Cookie"] = this.sessionCookie;

        const resp = await fetch(`${this.baseUrl}/api/containers/${encodeURIComponent(containerId)}/chunks`, {
          method: "PUT",
          headers,
          body: new Uint8Array(payload),
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        return { ok: true, sha256 };
      } catch (err) {
        attempt += 1;
        if (attempt > this.maxRetries) throw err;
        const backoffMs = Math.min(200 * 2 ** attempt, 10000);
        await new Promise((r) => setTimeout(r, backoffMs));
      }
    }
  }
}
