import { useEffect, useState } from "react";
import type { V2Attachment } from "../shared/types";
import {
  buildImageDataUrl,
  formatAttachmentSize,
  isSafeImageMime,
  type PendingAttachmentUpload,
} from "./attachmentState";
import { Icon } from "./conversationParts";

const MAX_PREVIEW_CACHE = 64;
const previewCache = new Map<string, string>();
const inFlightReads = new Map<string, Promise<string | null>>();

function rememberPreview(attachmentId: string, url: string): void {
  if (previewCache.has(attachmentId)) {
    previewCache.delete(attachmentId);
  } else if (previewCache.size >= MAX_PREVIEW_CACHE) {
    const oldest = previewCache.keys().next().value;
    if (oldest !== undefined) previewCache.delete(oldest);
  }
  previewCache.set(attachmentId, url);
}

export function primeAttachmentPreview(attachmentId: string, mimeType: string, dataB64: string): void {
  const url = buildImageDataUrl(mimeType, dataB64);
  if (url) rememberPreview(attachmentId, url);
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
      if (url) rememberPreview(attachment.attachment_id, url);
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

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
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
      data-attachment-lightbox="true"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="cv-lightbox">
        <div className="cv-lightbox-head">
          <span className="cv-ellipsis cv-lightbox-title">{attachment.filename}</span>
          <span className="cv-muted">
            {dims ? `${dims} · ${formatAttachmentSize(attachment.byte_size)}` : formatAttachmentSize(attachment.byte_size)}
          </span>
          <button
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
