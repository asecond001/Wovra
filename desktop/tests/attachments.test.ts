import assert from "node:assert/strict";
import { test } from "node:test";
import {
  arrayBufferToBase64,
  buildAttachmentOnlyPrompt,
  buildImageDataUrl,
  formatAttachmentSize,
  isSafeImageMime,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENTS_PER_MESSAGE,
  mergeUploadedAttachments,
  normalizeUploadFilename,
  removeAttachmentById,
  validateFilesForUpload,
} from "../src/renderer/attachmentState";
import { PreviewUrlCache } from "../src/renderer/AttachmentBar";
import * as v from "../src/main/validate";
import type { V2Attachment } from "../src/shared/types";

function sampleAttachment(overrides: Partial<V2Attachment> = {}): V2Attachment {
  return {
    attachment_id: "att-1",
    session_id: "sess-1",
    project_id: "proj-1",
    turn_id: null,
    filename: "shot.png",
    mime_type: "image/png",
    byte_size: 2048,
    sha256: "a".repeat(64),
    is_image: true,
    width: 640,
    height: 480,
    created_at_ms: 1_700_000_000_000,
    ...overrides,
  };
}

test("isSafeImageMime accepts only safe raster image formats and rejects SVG/HTML", () => {
  assert.equal(isSafeImageMime("image/png"), true);
  assert.equal(isSafeImageMime("image/jpeg"), true);
  assert.equal(isSafeImageMime("image/gif"), true);
  assert.equal(isSafeImageMime("image/webp"), true);
  assert.equal(isSafeImageMime("IMAGE/PNG; charset=binary"), true);
  assert.equal(isSafeImageMime("image/svg+xml"), false);
  assert.equal(isSafeImageMime("text/html"), false);
  assert.equal(isSafeImageMime("application/pdf"), false);
  assert.equal(isSafeImageMime(null), false);
});

test("buildImageDataUrl enforces strict CSP-safe raster MIME allowlist", () => {
  assert.equal(buildImageDataUrl("image/png", "AQID"), "data:image/png;base64,AQID");
  assert.equal(buildImageDataUrl("image/webp", "AQID"), "data:image/webp;base64,AQID");
  assert.equal(buildImageDataUrl("image/svg+xml", "PHN2Zz4="), null);
  assert.equal(buildImageDataUrl("text/html", "PGh0bWw+"), null);
  assert.equal(buildImageDataUrl("image/png", ""), null);
});

test("formatAttachmentSize formats bytes, KB, and MB cleanly", () => {
  assert.equal(formatAttachmentSize(0), "0 B");
  assert.equal(formatAttachmentSize(512), "512 B");
  assert.equal(formatAttachmentSize(1536), "1.5 KB");
  assert.equal(formatAttachmentSize(24 * 1024), "24 KB");
  assert.equal(formatAttachmentSize(3.5 * 1024 * 1024), "3.5 MB");
  assert.equal(formatAttachmentSize(15 * 1024 * 1024), "15 MB");
});

test("normalizeUploadFilename cleans paths/controls and names unnamed clipboard screenshots", () => {
  assert.equal(normalizeUploadFilename("/Users/me/shot.png", "image/png"), "shot.png");
  assert.equal(normalizeUploadFilename("..\\evil\\doc.pdf", "application/pdf"), "doc.pdf");
  assert.equal(normalizeUploadFilename("report..final.pdf", "application/pdf"), "report..final.pdf");
  assert.equal(normalizeUploadFilename("bad\nname.txt", "text/plain"), "bad_name.txt");
  const unnamedPng = normalizeUploadFilename("", "image/png", Date.UTC(2026, 0, 2, 3, 4, 5));
  assert.equal(unnamedPng, "截图-20260102030405.png");
  const unnamedPdf = normalizeUploadFilename("..", "application/pdf", Date.UTC(2026, 0, 2, 3, 4, 5));
  assert.equal(unnamedPdf, "文件-20260102030405.pdf");
});

test("validateFilesForUpload enforces non-empty, 20 MiB limit, and max 10 per message", () => {
  const res = validateFilesForUpload(
    [
      { name: "empty.txt", size: 0 },
      { name: "ok.png", size: 1024 },
      { name: "huge.bin", size: MAX_ATTACHMENT_BYTES + 1 },
      { name: "ok2.pdf", size: 5000 },
    ],
    8
  );
  assert.deepEqual(res.acceptedIndices, [1, 3]);
  assert.equal(res.errors.length, 2);
  assert.match(res.errors[0]!, /为空/);
  assert.match(res.errors[1]!, /20 MB/);

  const overCount = validateFilesForUpload(
    Array.from({ length: 3 }, (_, i) => ({ name: `f${i}.txt`, size: 10 })),
    MAX_ATTACHMENTS_PER_MESSAGE - 1
  );
  assert.deepEqual(overCount.acceptedIndices, [0]);
  assert.equal(overCount.errors.length, 1);
  assert.match(overCount.errors[0]!, /最多添加 10/);
});

test("buildAttachmentOnlyPrompt summarizes attachments for empty-text sends", () => {
  assert.equal(buildAttachmentOnlyPrompt([]), "");
  assert.equal(
    buildAttachmentOnlyPrompt([sampleAttachment({ filename: "screen.png" })]),
    "[附件: screen.png]"
  );
  const many = Array.from({ length: 7 }, (_, i) =>
    sampleAttachment({ attachment_id: `att-${i}`, filename: `f${i}.txt` })
  );
  assert.equal(
    buildAttachmentOnlyPrompt(many),
    "[附件: f0.txt, f1.txt, f2.txt, f3.txt, f4.txt 等 7 个文件]"
  );
});

test("arrayBufferToBase64 encodes multi-chunk binary payloads accurately", () => {
  const bytes = new Uint8Array(70_000);
  for (let i = 0; i < bytes.length; i++) bytes[i] = i & 0xff;
  const b64 = arrayBufferToBase64(bytes.buffer);
  assert.equal(b64, Buffer.from(bytes).toString("base64"));
});

test("mergeUploadedAttachments deduplicates, sorts, and removeAttachmentById removes cleanly", () => {
  const a1 = sampleAttachment({ attachment_id: "att-1", created_at_ms: 200 });
  const a2 = sampleAttachment({ attachment_id: "att-2", created_at_ms: 100 });
  const merged = mergeUploadedAttachments([a1], [a2, a1]);
  assert.deepEqual(
    merged.map((a) => a.attachment_id),
    ["att-2", "att-1"]
  );
  const afterRemove = removeAttachmentById(merged, "att-2");
  assert.deepEqual(
    afterRemove.map((a) => a.attachment_id),
    ["att-1"]
  );
});

test("main IPC attachment validators reject traversal, bad MIME, and invalid IDs", () => {
  assert.equal(v.v2AttachmentKind(undefined), "any");
  assert.equal(v.v2AttachmentKind("image"), "image");
  assert.throws(() => v.v2AttachmentKind("video"), v.InvalidArgError);

  assert.equal(v.v2AttachmentFilename("photo.png"), "photo.png");
  assert.equal(v.v2AttachmentFilename("report..final.pdf"), "report..final.pdf");
  assert.throws(() => v.v2AttachmentFilename(".."), v.InvalidArgError);
  assert.throws(() => v.v2AttachmentFilename("."), v.InvalidArgError);
  assert.throws(() => v.v2AttachmentFilename("../etc/passwd"), v.InvalidArgError);
  assert.throws(() => v.v2AttachmentFilename("sub/file.png"), v.InvalidArgError);
  assert.throws(() => v.v2AttachmentFilename("sub\\file.png"), v.InvalidArgError);
  assert.throws(() => v.v2AttachmentFilename("bad\x00.png"), v.InvalidArgError);

  assert.equal(v.v2AttachmentMime(null), null);
  assert.equal(v.v2AttachmentMime("image/png; charset=binary"), "image/png");
  assert.throws(() => v.v2AttachmentMime("not-a-mime"), v.InvalidArgError);

  assert.deepEqual(v.v2AttachmentIds(["att-1", "att-2"]), ["att-1", "att-2"]);
  assert.throws(() => v.v2AttachmentIds([]), v.InvalidArgError);
  assert.throws(
    () => v.v2AttachmentIds(Array.from({ length: 11 }, (_, i) => `att-${i}`)),
    v.InvalidArgError
  );
  assert.deepEqual(v.v2AttachmentListOptions({ stagedOnly: true }), { staged_only: true });
  assert.deepEqual(v.v2AttachmentListOptions({ turnId: "turn-1" }), { turn_id: "turn-1" });
});

test("PreviewUrlCache enforces byte budget, LRU eviction, and skips oversized individual URLs", () => {
  const cache = new PreviewUrlCache(4, 100, 50);
  // Individual item > maxSingleBytes (50) is NOT cached.
  assert.equal(cache.set("huge", "x".repeat(51)), false);
  assert.equal(cache.size, 0);
  assert.equal(cache.bytes, 0);

  // Fill up to byte budget (40 + 40 = 80 <= 100).
  assert.equal(cache.set("a", "a".repeat(40)), true);
  assert.equal(cache.set("b", "b".repeat(40)), true);
  assert.equal(cache.bytes, 80);

  // Touch "a" so "b" becomes LRU, then insert "c" (40 bytes -> evicts "b", keeps "a" & "c").
  assert.equal(cache.get("a"), "a".repeat(40));
  assert.equal(cache.set("c", "c".repeat(40)), true);
  assert.equal(cache.get("b"), undefined);
  assert.equal(cache.get("a"), "a".repeat(40));
  assert.equal(cache.get("c"), "c".repeat(40));
  assert.equal(cache.bytes, 80);
  assert.equal(cache.size, 2);
});
