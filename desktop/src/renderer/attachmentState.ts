import type { V2Attachment } from "../shared/types";

export const MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024;
export const MAX_ATTACHMENTS_PER_MESSAGE = 10;

export const SAFE_IMAGE_MIME_TYPES: ReadonlySet<string> = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
]);

export interface PendingAttachmentUpload {
  tempId: string;
  filename: string;
  byteSize: number;
  isImage: boolean;
}

export function isSafeImageMime(mimeType: string | null | undefined): boolean {
  if (!mimeType) return false;
  const base = mimeType.split(";")[0]!.trim().toLowerCase();
  return SAFE_IMAGE_MIME_TYPES.has(base);
}

/** Formats byte counts concisely for chips and metadata. */
export function formatAttachmentSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} KB`;
  const mb = kb / 1024;
  return `${mb < 10 ? mb.toFixed(1) : Math.round(mb)} MB`;
}

/** Returns a safe basename for pasted/dropped files, generating a fallback when unnamed. */
export function normalizeUploadFilename(
  rawName: string | null | undefined,
  mimeType: string | null | undefined,
  nowMs = Date.now()
): string {
  const base = (rawName ?? "").split(/[/\\]/).pop()?.trim() ?? "";
  if (base && base !== "." && base !== "..") {
    const cleaned = base
      .replace(/[\x00-\x1f\x7f]/g, "_")
      .replace(/\.\./g, "_")
      .trim();
    if (cleaned && cleaned !== "." && cleaned !== "..") {
      return cleaned.slice(0, 180);
    }
  }
  const ext = mimeExtension(mimeType);
  const stamp = new Date(nowMs).toISOString().replace(/[-:TZ.]/g, "").slice(0, 14);
  return isSafeImageMime(mimeType) ? `截图-${stamp}.${ext}` : `文件-${stamp}.${ext}`;
}

function mimeExtension(mimeType: string | null | undefined): string {
  const base = (mimeType ?? "").split(";")[0]!.trim().toLowerCase();
  switch (base) {
    case "image/png":
      return "png";
    case "image/jpeg":
      return "jpg";
    case "image/gif":
      return "gif";
    case "image/webp":
      return "webp";
    case "application/pdf":
      return "pdf";
    case "application/json":
      return "json";
    case "text/markdown":
      return "md";
    case "text/plain":
      return "txt";
    default:
      return "bin";
  }
}

export interface FileValidationResult {
  acceptedIndices: number[];
  errors: string[];
}

/** Validates candidate files against per-file size (20 MB), non-empty, and per-message count (10). */
export function validateFilesForUpload(
  files: ReadonlyArray<{ name: string; size: number }>,
  existingCount: number
): FileValidationResult {
  const acceptedIndices: number[] = [];
  const errors: string[] = [];
  let remaining = Math.max(0, MAX_ATTACHMENTS_PER_MESSAGE - existingCount);

  for (let i = 0; i < files.length; i++) {
    const f = files[i]!;
    const label = f.name.trim() || "未命名文件";
    if (f.size <= 0) {
      errors.push(`${label} 内容为空`);
      continue;
    }
    if (f.size > MAX_ATTACHMENT_BYTES) {
      errors.push(`${label} 超过 20 MB 限制`);
      continue;
    }
    if (remaining <= 0) {
      errors.push(`每条消息最多添加 ${MAX_ATTACHMENTS_PER_MESSAGE} 个附件`);
      break;
    }
    acceptedIndices.push(i);
    remaining -= 1;
  }
  return { acceptedIndices, errors };
}

/**
 * Builds a strict CSP-safe `data:` image URL for validated raster image MIME types only.
 * Returns `null` for non-raster or SVG MIME types so active content can never render in `<img>`.
 */
export function buildImageDataUrl(mimeType: string, dataB64: string): string | null {
  if (!isSafeImageMime(mimeType) || !dataB64) return null;
  const base = mimeType.split(";")[0]!.trim().toLowerCase();
  return `data:${base};base64,${dataB64}`;
}

/** Synthesizes concise prompt text when a user sends attachments with an empty text box. */
export function buildAttachmentOnlyPrompt(attachments: readonly V2Attachment[]): string {
  if (attachments.length === 0) return "";
  const names = attachments.slice(0, 5).map((a) => a.filename);
  const more = attachments.length > 5 ? ` 等 ${attachments.length} 个文件` : "";
  return `[附件: ${names.join(", ")}${more}]`;
}

/** Encodes an ArrayBuffer to base64 in chunks without blowing the JS argument stack. */
export function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const sub = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...sub);
  }
  return btoa(binary);
}

/** Merges newly uploaded attachments into an existing staged list without duplicates. */
export function mergeUploadedAttachments(
  existing: readonly V2Attachment[],
  added: readonly V2Attachment[]
): V2Attachment[] {
  if (added.length === 0) return [...existing];
  const byId = new Map<string, V2Attachment>();
  for (const item of existing) byId.set(item.attachment_id, item);
  for (const item of added) byId.set(item.attachment_id, item);
  return [...byId.values()].sort((a, b) => a.created_at_ms - b.created_at_ms);
}

export function removeAttachmentById(
  existing: readonly V2Attachment[],
  attachmentId: string
): V2Attachment[] {
  return existing.filter((a) => a.attachment_id !== attachmentId);
}
