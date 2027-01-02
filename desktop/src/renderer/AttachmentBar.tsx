import { useEffect, useRef, useState } from "react";
import type { V2Attachment } from "../shared/types";
import {
  buildImageDataUrl,
  formatAttachmentSize,
  isSafeImageMime,
  type PendingAttachmentUpload,
} from "./attachmentState";
import { Icon } from "./conversationParts";

export const MAX_PREVIEW_CACHE_ENTRIES = 32;
export const MAX_PREVIEW_CACHE_BYTES = 32 * 1024 * 1024;
export const MAX_SINGLE_CACHED_PREVIEW_BYTES = 8 * 1024 * 1024;

/** Byte-budgeted LRU cache for rendered attachment image data URLs. */
export class PreviewUrlCache {
  private readonly map = new Map<string, string>();
  private totalBytes = 0;

  constructor(
    private readonly maxEntries = MAX_PREVIEW_CACHE_ENTRIES,
    private readonly maxBytes = MAX_PREVIEW_CACHE_BYTES,
    private readonly maxSingleBytes = MAX_SINGLE_CACHED_PREVIEW_BYTES
  ) {}

  get(key: string): string | undefined {
    const val = this.map.get(key);
    if (val === undefined) return undefined;
    // Refresh LRU recency.
    this.map.delete(key);
    this.map.set(key, val);
    return val;
  }

  set(key: string, url: string): boolean {
    if (url.length > this.maxSingleBytes || url.length > this.maxBytes) {
      // Oversized images are loaded on-demand and released on unmount rather than pinning cache RAM.
      this.delete(key);
      return false;
    }
    this.delete(key);
    while (
      this.map.size >= this.maxEntries ||
      this.totalBytes + url.length > this.maxBytes
    ) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.delete(oldest);
    }
    this.map.set(key, url);
    this.totalBytes += url.length;
    return true;
  }

  delete(key: string): void {
    const prev = this.map.get(key);
    if (prev !== undefined) {
      this.totalBytes -= prev.length;
      this.map.delete(key);
    }
  }

  get size(): number {
    return this.map.size;
  }

  get bytes(): number {
    return this.totalBytes;
  }
}

const previewCache = new PreviewUrlCache();
const inFlightReads = new Map<string, Promise<string | null>>();

export function primeAttachmentPreview(attachmentId: string, mimeType: string, dataB64: string): void {
  const url = buildImageDataUrl(mimeType, dataB64);
  if (url) previewCache.set(attachmentId, url);
}

async function loadImagePreview(attachment: V2Attachment): Promise<string | null> {
  const cached = previewCache.get(attachment.attachment_id);
  if (cached) return cached;
  const pending = inFlightReads.get(attachment.attachment_id);
  if (pending) return pending;
  const req = window.wovra
    .v2ReadAttachment(attachment.attachment_id)
    .then((res) => {
      const url = buildImageDataUrl(res.attachment.mime_type, res.dataB64);
      if (url) previewCache.set(attachment.attachment_id, url);
      return url;
    })
    .catch(() => null)
    .finally(() => {
      inFlightReads.delete(attachment.attachment_id);
    });
  inFlightReads.set(attachment.attachment_id, req);
  return req;
}

function useAttachmentPreview(attachment: V2Attachment): string | null {
  const canPreview = attachment.is_image && isSafeImageMime(attachment.mime_type);
  const [url, setUrl] = useState<string | null>(() =>
    canPreview ? (previewCache.get(attachment.attachment_id) ?? null) : null
  );

  useEffect(() => {
    if (!canPreview) {
      setUrl(null);
      return;
    }
    const cached = previewCache.get(attachment.attachment_id);
    if (cached) {
      setUrl(cached);
      return;
    }
    let alive = true;
    void loadImagePreview(attachment).then((loaded) => {
      if (alive) setUrl(loaded);
    });
    return () => {
      alive = false;
    };
  }, [attachment, canPreview]);

  return url;
}

export function ImagePreviewModal({
  attachment,
  onClose,
}: {
  attachment: V2Attachment;
  onClose: () => void;
}) {
  const url = useAttachmentPreview(attachment);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    requestAnimationFrame(() => closeBtnRef.current?.focus());
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        if (document.activeElement?.closest(".host-stack")) return;
        e.preventDefault();
        onClose();
      } else if (e.key === "Tab" && dialogRef.current) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), [tabindex]:not([tabindex="-1"])'
        );
        if (focusables.length === 0) return;
        const first = focusables[0]!;
        const last = focusables[focusables.length - 1]!;
        if (!dialogRef.current.contains(document.activeElement)) {
          e.preventDefault();
          first.focus();
        } else if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const dims =
    attachment.width && attachment.height ? `${attachment.width} × ${attachment.height}` : null;

  return (
    <div
      className="cv-lightbox-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="预览"
      data-modal="attachment-preview"
      data-attachment-lightbox="true"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div ref={dialogRef} className="cv-lightbox">
        <div className="cv-lightbox-head">
          <span className="cv-ellipsis cv-lightbox-title">{attachment.filename}</span>
          <span className="cv-muted">
            {dims ? `${dims} · ${formatAttachmentSize(attachment.byte_size)}` : formatAttachmentSize(attachment.byte_size)}
          </span>
          <button
            ref={closeBtnRef}
            type="button"
            className="cv-icon-btn"
            aria-label="关闭"
            title="关闭"
            onClick={onClose}
          >
            <Icon name="close" />
          </button>
        </div>
        <div className="cv-lightbox-body">
          {url ? (
            <img className="cv-lightbox-img" src={url} alt={attachment.filename} />
          ) : (
            <div className="cv-muted">加载中</div>
          )}
        </div>
      </div>
    </div>
  );
}

function ImageThumb({
  attachment,
  onPreview,
  onRemove,
  disabled,
}: {
  attachment: V2Attachment;
  onPreview: (att: V2Attachment) => void;
  onRemove?: (attachmentId: string) => void;
  disabled?: boolean;
}) {
  const url = useAttachmentPreview(attachment);
  return (
    <div className="cv-att-thumb" data-attachment-id={attachment.attachment_id} data-attachment-kind="image">
      <button
        type="button"
        className="cv-att-thumb-btn"
        aria-label="预览"
        title="预览"
        onClick={() => onPreview(attachment)}
      >
        {url ? (
          <img src={url} alt={attachment.filename} />
        ) : (
          <span className="cv-att-thumb-fallback">
            <Icon name="image" />
          </span>
        )}
      </button>
      {onRemove && (
        <button
          type="button"
          className="cv-att-remove"
          aria-label="移除"
          title="移除"
          disabled={disabled}
          data-action="remove-attachment"
          onClick={() => onRemove(attachment.attachment_id)}
        >
          <Icon name="close" />
        </button>
      )}
    </div>
  );
}

function FileChip({
  attachment,
  onRemove,
  disabled,
}: {
  attachment: V2Attachment;
  onRemove?: (attachmentId: string) => void;
  disabled?: boolean;
}) {
  return (
    <div className="cv-att-chip" data-attachment-id={attachment.attachment_id} data-attachment-kind="file">
      <Icon name="file" />
      <span className="cv-ellipsis cv-att-name">{attachment.filename}</span>
      <span className="cv-att-size">{formatAttachmentSize(attachment.byte_size)}</span>
      {onRemove && (
        <button
          type="button"
          className="cv-icon-btn cv-att-chip-remove"
          aria-label="移除"
          title="移除"
          disabled={disabled}
          data-action="remove-attachment"
          onClick={() => onRemove(attachment.attachment_id)}
        >
          <Icon name="close" />
        </button>
      )}
    </div>
  );
}

/** Staged attachments strip displayed inside the Composer above the text input. */
export function AttachmentBar({
  attachments,
  uploading,
  disabled,
  onRemove,
  onPreview,
}: {
  attachments: V2Attachment[];
  uploading: PendingAttachmentUpload[];
  disabled?: boolean;
  onRemove: (attachmentId: string) => void;
  onPreview: (attachment: V2Attachment) => void;
}) {
  if (attachments.length === 0 && uploading.length === 0) return null;

  return (
    <div className="cv-att-bar" data-attachment-bar="true">
      {attachments.map((att) =>
        att.is_image && isSafeImageMime(att.mime_type) ? (
          <ImageThumb
            key={att.attachment_id}
            attachment={att}
            onPreview={onPreview}
            onRemove={onRemove}
            disabled={disabled}
          />
        ) : (
          <FileChip
            key={att.attachment_id}
            attachment={att}
            onRemove={onRemove}
            disabled={disabled}
          />
        )
      )}
      {uploading.map((item) => (
        <div key={item.tempId} className="cv-att-chip cv-att-uploading" data-attachment-uploading="true">
          <Icon name={item.isImage ? "image" : "file"} />
          <span className="cv-ellipsis cv-att-name">{item.filename}</span>
          <span className="cv-att-size">上传中</span>
        </div>
      ))}
    </div>
  );
}

/** Read-only attachments list rendered inside a submitted user message bubble. */
export function MessageAttachments({
  attachments,
  onPreview,
}: {
  attachments: V2Attachment[];
  onPreview: (attachment: V2Attachment) => void;
}) {
  if (attachments.length === 0) return null;

  return (
    <div className="cv-msg-atts" data-message-attachments="true">
      {attachments.map((att) =>
        att.is_image && isSafeImageMime(att.mime_type) ? (
          <ImageThumb key={att.attachment_id} attachment={att} onPreview={onPreview} />
        ) : (
          <FileChip key={att.attachment_id} attachment={att} />
        )
      )}
    </div>
  );
}
