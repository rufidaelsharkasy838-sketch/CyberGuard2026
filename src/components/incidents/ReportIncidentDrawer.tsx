import React, { useEffect, useState } from 'react';
import { AlertCircle } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError } from '../../lib/api';
import {
  AssignableAnalystOption,
  Incident,
  IncidentMetaResponse,
  IncidentStatus,
  ReportableAssetOption,
  Severity,
} from '../../types/cyberguard';
import { SlideOverDrawer } from '../ui/SlideOverDrawer';

interface ReportIncidentDrawerProps {
  open: boolean;
  onClose: () => void;
  onCreated: (incident: Incident) => void;
}

const DEFAULT_VECTORS = [
  'Email & Phishing',
  'Identity & Access',
  'Cloud Storage',
  'Endpoint & Host',
  'Network Perimeter',
  'Container Runtime',
];

export const ReportIncidentDrawer: React.FC<ReportIncidentDrawerProps> = ({
  open,
  onClose,
  onCreated,
}) => {
  const { user, authorizedFetch } = useAuth();
  const canTriage = user?.role === 'Admin' || user?.role === 'Security Analyst';

  const [assets, setAssets] = useState<ReportableAssetOption[]>([]);
  const [analysts, setAnalysts] = useState<AssignableAnalystOption[]>([]);
  const [vectors, setVectors] = useState<string[]>(DEFAULT_VECTORS);

  const [title, setTitle] = useState('');
  const [severity, setSeverity] = useState<Severity>('High');
  const [vector, setVector] = useState('Email & Phishing');
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [customAsset, setCustomAsset] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [mitreTactic, setMitreTactic] = useState('TA0001 · Initial Access');
  const [status, setStatus] = useState<IncidentStatus>('Open');
  const [assigneeId, setAssigneeId] = useState('');
  const [summary, setSummary] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !user) return;
    let active = true;
    setError(null);

    authorizedFetch<IncidentMetaResponse>('/incidents/meta')
      .then((meta) => {
        if (!active) return;
        setAssets(Array.isArray(meta?.reportableAssets) ? meta.reportableAssets : []);
        setAnalysts(Array.isArray(meta?.assignableAnalysts) ? meta.assignableAnalysts : []);
        if (Array.isArray(meta?.vectors) && meta.vectors.length > 0) {
          setVectors(meta.vectors);
        }
      })
      .catch(() => {
        // Non-blocking: user can still submit incident with custom asset text
      });

    return () => {
      active = false;
    };
  }, [authorizedFetch, open, user]);

  const resetForm = () => {
    setTitle('');
    setSeverity('High');
    setVector('Email & Phishing');
    setSelectedAssetId('');
    setCustomAsset('');
    setSourceIp('');
    setMitreTactic('TA0001 · Initial Access');
    setStatus('Open');
    setAssigneeId('');
    setSummary('');
    setError(null);
  };

  const handleClose = () => {
    setError(null);
    onClose();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    if (title.trim().length < 3) {
      setError('Incident title must be at least 3 characters.');
      return;
    }
    if (summary.trim().length < 5) {
      setError('Observation details must be at least 5 characters.');
      return;
    }

    setSubmitting(true);
    setError(null);

    try {
      const payload: Record<string, unknown> = {
        title: title.trim(),
        severity,
        vector,
        summary: summary.trim(),
      };

      if (selectedAssetId) {
        payload.assetId = selectedAssetId;
      } else if (customAsset.trim()) {
        payload.affectedAsset = customAsset.trim();
      }

      if (sourceIp.trim()) {
        payload.sourceIp = sourceIp.trim();
      }
      if (mitreTactic.trim()) {
        payload.mitreTactic = mitreTactic.trim();
      }

      if (canTriage) {
        payload.status = status;
        if (assigneeId) {
          payload.assigneeId = assigneeId;
        }
      }

      const res = await authorizedFetch<{ incident: Incident }>('/incidents', {
        method: 'POST',
        body: payload,
      });

      resetForm();
      onCreated(res.incident);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to submit security incident.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <SlideOverDrawer
      open={open}
      onClose={handleClose}
      title="Report Security Incident"
      subtitle={user ? `Reporter: ${user.fullName} (${user.role})` : undefined}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200"
          >
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <div>
          <label htmlFor="inc-title" className="block text-xs font-medium text-slate-300 mb-1.5">
            Incident Title
          </label>
          <input
            id="inc-title"
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. Suspicious invoice attachment from external sender"
            className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            required
            minLength={3}
          />
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="inc-sev" className="block text-xs font-medium text-slate-300 mb-1.5">
              Severity
            </label>
            <select
              id="inc-sev"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as Severity)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <div>
            <label htmlFor="inc-vec" className="block text-xs font-medium text-slate-300 mb-1.5">
              Threat Vector
            </label>
            <select
              id="inc-vec"
              value={vector}
              onChange={(e) => setVector(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            >
              {vectors.map((vec) => (
                <option key={vec} value={vec}>
                  {vec}
                </option>
              ))}
            </select>
          </div>
        </div>

        {assets.length > 0 && (
          <div>
            <label
              htmlFor="inc-asset-select"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
              Registered Asset {user?.role === 'Employee' ? '(Corporate Assets)' : ''}
            </label>
            <select
              id="inc-asset-select"
              value={selectedAssetId}
              onChange={(e) => setSelectedAssetId(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
            >
              <option value="">Select registered asset (optional)</option>
              {assets.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.hostname}
                  {asset.environment ? ` · ${asset.environment}` : ''}
                </option>
              ))}
            </select>
          </div>
        )}

        {!selectedAssetId && (
          <div>
            <label htmlFor="inc-asset" className="block text-xs font-medium text-slate-300 mb-1.5">
              Affected Asset or Hostname
            </label>
            <input
              id="inc-asset"
              type="text"
              value={customAsset}
              onChange={(e) => setCustomAsset(e.target.value)}
              placeholder="e.g. mail-relay-02.corp or mac-fin-2084.corp"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
            />
          </div>
        )}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="inc-ip" className="block text-xs font-medium text-slate-300 mb-1.5">
              Source IP (Optional)
            </label>
            <input
              id="inc-ip"
              type="text"
              value={sourceIp}
              onChange={(e) => setSourceIp(e.target.value)}
              placeholder="e.g. 185.220.101.44"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="inc-tactic" className="block text-xs font-medium text-slate-300 mb-1.5">
              MITRE ATT&amp;CK Tactic
            </label>
            <input
              id="inc-tactic"
              type="text"
              value={mitreTactic}
              onChange={(e) => setMitreTactic(e.target.value)}
              placeholder="TA0001 · Initial Access"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>

        {canTriage && (
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="inc-status" className="block text-xs font-medium text-slate-300 mb-1.5">
                Initial Status
              </label>
              <select
                id="inc-status"
                value={status}
                onChange={(e) => setStatus(e.target.value as IncidentStatus)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="Open">Open</option>
                <option value="Investigating">Investigating</option>
                <option value="Contained">Contained</option>
              </select>
            </div>

            <div>
              <label htmlFor="inc-assignee" className="block text-xs font-medium text-slate-300 mb-1.5">
                Assign Responder
              </label>
              <select
                id="inc-assignee"
                value={assigneeId}
                onChange={(e) => setAssigneeId(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="">Unassigned</option>
                {analysts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.fullName}
                  </option>
                ))}
              </select>
            </div>
          </div>
        )}

        <div>
          <label htmlFor="inc-desc" className="block text-xs font-medium text-slate-300 mb-1.5">
            Observation Details
          </label>
          <textarea
            id="inc-desc"
            rows={4}
            value={summary}
            onChange={(e) => setSummary(e.target.value)}
            placeholder="Describe indicators, timestamps, or suspicious behavior..."
            className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            required
            minLength={5}
          />
        </div>

        <div className="pt-2 flex justify-end gap-2">
          <button
            type="button"
            onClick={handleClose}
            className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:text-white"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-400 disabled:opacity-60"
          >
            {submitting ? 'Submitting...' : 'Submit Report'}
          </button>
        </div>
      </form>
    </SlideOverDrawer>
  );
};
