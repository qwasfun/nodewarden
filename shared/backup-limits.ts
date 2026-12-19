// Worker restore, Worker export and the Web Vault's final ZIP must all agree.
const MiB = 1024 * 1024;
export const MAX_BACKUP_ARCHIVE_BYTES = 64 * MiB;
const MAX_BACKUP_ARCHIVE_ENTRY_COUNT = 10_000;
const MAX_BACKUP_EXTRACTED_BYTES = 64 * MiB;
const MAX_BACKUP_DB_JSON_BYTES = 32 * MiB;

export interface BackupManifestSendFileBlob {
  sendId: string;
  fileId: string;
  blobName: string;
  sizeBytes: number;
}

export interface BackupManifestAttachmentBlob {
  cipherId: string;
  attachmentId: string;
  blobName: string;
  sizeBytes: number;
}

export interface BackupBlobManifest {
  attachmentBlobs?: BackupManifestAttachmentBlob[];
  sendFileBlobs?: BackupManifestSendFileBlob[];
}

export class BackupLimitError extends Error {}

export function validateArchiveSize(bytes: number): void {
  if (bytes > MAX_BACKUP_ARCHIVE_BYTES) {
    throw new BackupLimitError(`Backup archive is too large. The current restore limit is ${MAX_BACKUP_ARCHIVE_BYTES / MiB} MiB`);
  }
}

export function createBackupEntryValidator() {
  let count = 0;
  let extracted = 0;
  return (name: string, bytes: number): void => {
    if (++count > MAX_BACKUP_ARCHIVE_ENTRY_COUNT) {
      throw new BackupLimitError(`Backup archive contains too many files. The current restore limit is ${MAX_BACKUP_ARCHIVE_ENTRY_COUNT} files`);
    }
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      throw new Error(`Backup archive contains an invalid file size: ${name}`);
    }
    if (name === 'db.json' && bytes > MAX_BACKUP_DB_JSON_BYTES) {
      throw new BackupLimitError(`Backup archive database payload is too large. The current restore limit is ${MAX_BACKUP_DB_JSON_BYTES / MiB} MiB`);
    }
    extracted += bytes;
    if (extracted > MAX_BACKUP_EXTRACTED_BYTES) {
      throw new BackupLimitError(`Backup archive expands beyond the current restore limit of ${MAX_BACKUP_EXTRACTED_BYTES / MiB} MiB`);
    }
  };
}

// Both exports use store-only ZIP entries without comments or extra fields.
// Include the end record (22), local header (30), central header (46) and
// each UTF-8 filename twice, so even an archive exactly at the limit fits.
export function preflightBackupZip(files: Record<string, Uint8Array>, inline?: BackupBlobManifest) {
  const validate = createBackupEntryValidator();
  const encoder = new TextEncoder();
  let archiveBytes = 22;
  function add(path: string, sizeBytes: number) {
    validate(path, sizeBytes);
    archiveBytes += 30 + 46 + 2 * encoder.encode(path).byteLength + sizeBytes;
  }
  for (const [path, bytes] of Object.entries(files)) add(path, bytes.byteLength);

  const downloads = [
    ...(inline?.attachmentBlobs || []).map(({ cipherId, attachmentId, blobName, sizeBytes }) =>
      ({ path: `attachments/${cipherId}/${attachmentId}.bin`, blobName, sizeBytes })),
    ...(inline?.sendFileBlobs || []).map(({ sendId, fileId, blobName, sizeBytes }) =>
      ({ path: `sends/${sendId}/${fileId}.bin`, blobName, sizeBytes })),
  ];
  for (const entry of downloads) add(entry.path, entry.sizeBytes);
  validateArchiveSize(archiveBytes);
  return downloads;
}
