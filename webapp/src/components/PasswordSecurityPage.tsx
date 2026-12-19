import { useLayoutEffect, useMemo, useState } from 'preact/hooks';
import { AlertTriangle, CheckCircle2, ExternalLink, Eye, EyeOff, RefreshCw, ScanSearch, ShieldAlert, ShieldCheck, Unplug } from 'lucide-preact';
import { Link } from 'wouter';
import { maskSecret } from '@/components/vault/vault-page-helpers';
import { getPasswordSecurityState, readPasswordSecurityState, startPasswordSecurityScan, subscribePasswordSecurityState, type PasswordSecurityState } from '@/lib/password-security-cache';
import { getLocale, t } from '@/lib/i18n';
import { isEligibleCipher } from '@/lib/password-security';
import type { Cipher } from '@/lib/types';

interface PasswordSecurityPageProps {
  account: string;
  ciphers: Cipher[];
  loading: boolean;
}

type PasswordSecurityFilter = 'exposed' | 'reused' | 'weak' | 'all';

function formatCheckedAt(value: number): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(value);
}

export default function PasswordSecurityPage(props: PasswordSecurityPageProps) {
  const [securityState, setSecurityState] = useState<PasswordSecurityState | null>(null);
  const [filter, setFilter] = useState<PasswordSecurityFilter>('all');
  const [revealedPasswordIds, setRevealedPasswordIds] = useState<Set<string>>(() => new Set());
  useLayoutEffect(() => {
    setRevealedPasswordIds(new Set());
    if (props.loading) {
      getPasswordSecurityState(props.account, null);
      setSecurityState(null);
      return;
    }
    setSecurityState(getPasswordSecurityState(props.account, props.ciphers));
    return subscribePasswordSecurityState(() => setSecurityState(readPasswordSecurityState(props.account)));
  }, [props.account, props.ciphers, props.loading]);

  const { report, scannedAt, scanning, progress, scanError } = securityState ?? {};
  const outstanding = (report?.pendingCount ?? 0) + (report?.unavailableCount ?? 0);
  const eligibleCount = useMemo(() => props.ciphers.filter(isEligibleCipher).length, [props.ciphers]);
  const ciphersById = useMemo(() => new Map(props.ciphers.map((cipher) => [cipher.id, cipher])), [props.ciphers]);
  const filteredItems = useMemo(() => {
    if (!report || filter === 'all') return report?.items || [];
    if (filter === 'exposed') return report.items.filter((item) => (item.exposedCount || 0) > 0);
    if (filter === 'reused') return report.items.filter((item) => item.reusedCount > 1);
    return report.items.filter((item) => item.weak);
  }, [filter, report]);
  const revealableIds = useMemo(() => {
    const ids = new Set<string>();
    for (const { cipherId } of report?.items ?? []) {
      const cipher = ciphersById.get(cipherId);
      if (cipher && Number(cipher.reprompt) !== 1) ids.add(cipherId);
    }
    return ids;
  }, [report, ciphersById]);
  const allPasswordsVisible = useMemo(() => revealableIds.size > 0 &&
    [...revealableIds].every((id) => revealedPasswordIds.has(id)), [revealableIds, revealedPasswordIds]);

  const togglePasswordVisibility = (cipherId: string) => {
    setRevealedPasswordIds((current) => {
      const next = new Set(current);
      if (next.has(cipherId)) next.delete(cipherId);
      else next.add(cipherId);
      return next;
    });
  };

  const toggleAllPasswordVisibility = () => {
    setRevealedPasswordIds(allPasswordsVisible ? new Set() : new Set(revealableIds));
  };

  // Progress updates must not rebuild every password row.
  const resultRows = useMemo(() => filteredItems.map((item) => {
    const cipher = ciphersById.get(item.cipherId);
    const name = String(cipher?.decName || cipher?.name || '');
    const canReveal = revealableIds.has(item.cipherId);
    const password = canReveal ? String(cipher?.login?.decPassword || '') : '';
    const passwordVisible = canReveal && revealedPasswordIds.has(item.cipherId);
    return <article className="password-security-item" key={item.cipherId}>
      <div className="password-security-item-main">
        <div className="password-security-item-header">
          <strong>{name || t('txt_no_name')}</strong>
          <div className="password-security-badges">
            {(item.pending || item.unavailable) && <span className="risk-badge muted">{t('txt_password_security_not_checked')}</span>}
            {(item.exposedCount || 0) > 0 && <span className="risk-badge danger">{t('txt_password_security_exposed_short', { count: item.exposedCount || 0 })}</span>}
            {item.weak && <span className="risk-badge weak">{t('txt_password_security_weak_short')}</span>}
            {item.reusedCount > 1 && <span className="risk-badge reused">{t('txt_password_security_reused_short')}</span>}
          </div>
        </div>
        <span className="password-security-password">{canReveal ? (passwordVisible ? password : maskSecret(password)) : t('txt_master_password_reprompt')}</span>
      </div>
      <div className="password-security-item-actions">
        {canReveal && <button type="button" className="btn btn-secondary small" onClick={() => togglePasswordVisibility(item.cipherId)}>
          {passwordVisible ? <EyeOff size={14} className="btn-icon" /> : <Eye size={14} className="btn-icon" />}
          {passwordVisible ? t('txt_hide') : t('txt_reveal')}
        </button>}
        <Link href={`/vault?cipher=${encodeURIComponent(item.cipherId)}`} className="btn btn-secondary small password-security-open">
          <ExternalLink size={14} className="btn-icon" />{t('txt_password_security_jump')}
        </Link>
      </div>
    </article>;
  }), [filteredItems, ciphersById, revealableIds, revealedPasswordIds, getLocale()]);

  const scan = (mode: 'pending' | 'all') => {
    setRevealedPasswordIds(new Set());
    setFilter('all');
    void startPasswordSecurityScan(props.account, props.ciphers, mode);
  };

  return (
    <section className="password-security-page" aria-label={t('txt_password_security')}>
      <div className="password-security-intro card">
        <div className="password-security-intro-icon"><ShieldCheck size={22} /></div>
        <div>
          <h2>{t('txt_password_security')}</h2>
          <p>{t('txt_password_security_privacy')}</p>
          {scannedAt && <p className="password-security-checked-at">{t('txt_password_security_last_checked', { value: formatCheckedAt(scannedAt) })}</p>}
        </div>
        <div className="password-security-intro-actions">
          {revealableIds.size > 0 && <button type="button" className="btn btn-secondary password-security-toggle-all" onClick={toggleAllPasswordVisibility}>
            {allPasswordsVisible ? <EyeOff size={16} className="btn-icon" /> : <Eye size={16} className="btn-icon" />}
            {allPasswordsVisible ? t('txt_password_security_hide_all') : t('txt_password_security_show_all')}
          </button>}
          <button type="button" className="btn btn-primary password-security-scan" disabled={props.loading || scanning || eligibleCount === 0} onClick={() => scan('all')}>
            {scanning ? <RefreshCw size={16} className="btn-icon spin" /> : <ScanSearch size={16} className="btn-icon" />}
            {scanning ? t('txt_checking_password_security') : report ? t('txt_recheck_password_security') : t('txt_check_password_security')}
          </button>
        </div>
      </div>

      {!report && !scanning && !props.loading && (
        <div className="password-security-empty card">
          <ShieldCheck size={26} aria-hidden="true" />
          <strong>{eligibleCount ? t('txt_password_security_ready') : t('txt_password_security_no_login')}</strong>
          <span>{eligibleCount ? t('txt_password_security_manual') : t('txt_password_security_no_login_help')}</span>
        </div>
      )}

      {(scanning || report) && (
        <div className="password-security-summary" aria-live="polite">
          <SecurityMetric icon={<ShieldAlert size={18} />} tone="danger" label={t('txt_exposed_passwords')} value={report?.exposedCount ?? 0} active={filter === 'exposed'} disabled={!report} onClick={() => setFilter('exposed')} />
          <SecurityMetric icon={<AlertTriangle size={18} />} tone="warning" label={t('txt_reused_passwords')} value={report?.reusedCount ?? 0} active={filter === 'reused'} disabled={!report} onClick={() => setFilter('reused')} />
          <SecurityMetric icon={<AlertTriangle size={18} />} tone="warning" label={t('txt_weak_passwords')} value={report?.weakCount ?? 0} active={filter === 'weak'} disabled={!report} onClick={() => setFilter('weak')} />
          <SecurityMetric icon={<CheckCircle2 size={18} />} tone="primary" label={t('txt_passwords_checked')} value={`${scanning && progress ? progress.checked : report?.checkedCount || 0} / ${scanning && progress ? progress.total : report?.eligibleCount || 0}`} active={filter === 'all'} disabled={!report} onClick={() => setFilter('all')} />
        </div>
      )}

      {scanError && <div className="password-security-notice warning card" role="alert"><Unplug size={16} />{t('txt_password_security_check_failed')}</div>}

      {report && (
        <section className="password-security-results card">
          {outstanding > 0 && (
            <div className="password-security-pending">
              <span role="status">{t('txt_password_security_pending', { count: outstanding })}</span>
              <button type="button" className="btn btn-secondary small" disabled={scanning || props.loading} onClick={() => scan('pending')}>
                <RefreshCw size={14} aria-hidden="true" />{t('txt_password_security_scan_pending')}
              </button>
            </div>
          )}
          {report.unavailableCount > 0 && (
            <div className="password-security-notice warning"><Unplug size={16} />{t('txt_password_security_unavailable', { count: report.unavailableCount })}</div>
          )}
          {!report.items.length ? (
            <div className="password-security-empty compact"><CheckCircle2 size={25} /><strong>{t('txt_no_password_risks')}</strong></div>
          ) : !filteredItems.length ? (
            <div className="password-security-empty compact"><CheckCircle2 size={25} /><strong>{t('txt_no_password_risks_in_filter')}</strong></div>
          ) : (
            <div className="password-security-list">
              {resultRows}
            </div>
          )}
        </section>
      )}
    </section>
  );
}

function SecurityMetric(props: { icon: preact.ComponentChildren; tone: 'danger' | 'warning' | 'primary'; label: string; value: string | number; active: boolean; disabled: boolean; onClick: () => void }) {
  return <button type="button" className={`password-security-metric ${props.tone}`} aria-pressed={props.active} disabled={props.disabled} onClick={props.onClick}><span>{props.icon}</span><div><strong>{props.value}</strong><small>{props.label}</small></div></button>;
}
