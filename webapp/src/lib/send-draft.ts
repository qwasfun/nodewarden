import type { Send, SendDraft } from './types';

type SendDays = Pick<SendDraft, 'deletionDays' | 'expirationDays'>;
export type SendEditDraft = SendDraft & { originalDays?: SendDays };

function remainingDays(send: Send): SendDays {
  const now = Date.now();
  function daysUntil(iso: string | null | undefined, fallback: number): string {
    const deadline = iso ? Date.parse(iso) : NaN;
    if (!Number.isFinite(deadline)) return String(fallback);
    return String(Math.max(0, Math.ceil((deadline - now) / 86400_000)));
  }
  return {
    deletionDays: daysUntil(send.deletionDate, 7),
    expirationDays: daysUntil(send.expirationDate, 0),
  };
}

export function draftFromSend(send: Send): SendEditDraft {
  // Remember what the editor displayed, even if a deadline passes before save.
  const originalDays = remainingDays(send);
  return {
    id: send.id,
    type: Number(send.type) === 1 ? 'file' : 'text',
    name: send.decName || '',
    notes: send.decNotes || '',
    text: send.decText || '',
    file: null,
    ...originalDays,
    originalDays,
    maxAccessCount: send.maxAccessCount !== null && send.maxAccessCount !== undefined ? String(send.maxAccessCount) : '',
    password: '',
    hasPassword: !!send.password,
    disabled: !!send.disabled,
  };
}

export function sendDateChanges(send: Send, draft: SendEditDraft) {
  const initial = draft.originalDays ?? remainingDays(send);
  return {
    deletion: draft.deletionDays !== initial.deletionDays,
    expiration: draft.expirationDays !== initial.expirationDays,
  };
}
