import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Lock,
  MessageSquare,
  RefreshCw,
  Send,
  Trash2,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError } from '../../lib/api';
import {
  AssignableAnalystOption,
  Incident,
  IncidentComment,
  IncidentStatus,
} from '../../types/cyberguard';
import { IncidentStatusText, SeverityText } from '../ui/SemanticStatus';
import { SlideOverDrawer } from '../ui/SlideOverDrawer';

interface IncidentDetailDrawerProps {
  incident: Incident | null;
  onClose: () => void;
  onIncidentUpdated: (updated: Incident) => void;
  onIncidentDeleted?: (deletedId: string, label: string) => void;
  assignableAnalysts?: AssignableAnalystOption[];
}

function formatCommentTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Just now';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export const IncidentDetailDrawer: React.FC<IncidentDetailDrawerProps> = ({
  incident,
  onClose,
  onIncidentUpdated,
  onIncidentDeleted,
  assignableAnalysts = [],
}) => {
  const { user, authorizedFetch } = useAuth();
  const [detailIncident, setDetailIncident] = useState<Incident | null>(incident);
  const [comments, setComments] = useState<IncidentComment[]>([]);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [updatingAssignee, setUpdatingAssignee] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const [commentBody, setCommentBody] = useState('');
  const [isInternalNote, setIsInternalNote] = useState(false);
  const [postingComment, setPostingComment] = useState(false);
  const [commentError, setCommentError] = useState<string | null>(null);

  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const canManage = user?.role === 'Admin' || user?.role === 'Security Analyst';
  const canDelete = user?.role === 'Admin';

  const loadIncidentDetail = useCallback(
    async (incidentId: string) => {
      setLoadingDetail(true);
      setDetailError(null);
      try {
        const data = await authorizedFetch<{
          incident?: Incident;
          comments?: IncidentComment[];
        }>(`/incidents/${incidentId}`);

        if (data?.incident) {
          setDetailIncident(data.incident);
        }
        setComments(Array.isArray(data?.comments) ? data.comments : []);
      } catch (err) {
        setDetailError(
          err instanceof ApiError ? err.message : 'Unable to load incident investigation details.',
        );
      } finally {
        setLoadingDetail(false);
      }
    },
    [authorizedFetch],
  );

  useEffect(() => {
    setDetailIncident(incident);
    setComments([]);
    setDetailError(null);
    setActionError(null);
    setActionSuccess(null);
    setCommentError(null);
    setCommentBody('');
    setIsInternalNote(false);
    setConfirmDelete(false);

    if (incident?.id) {
      void loadIncidentDetail(incident.id);
    }
  }, [incident, loadIncidentDetail]);

  const handleStatusChange = async (status: IncidentStatus) => {
    if (!detailIncident || !canManage || detailIncident.status === status) return;
    setUpdatingStatus(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await authorizedFetch<{ incident: Incident }>(`/incidents/${detailIncident.id}`, {
        method: 'PATCH',
        body: { status },
      });
      setDetailIncident(res.incident);
      onIncidentUpdated(res.incident);
      setActionSuccess(`Status updated to ${res.incident.status}.`);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to update incident status.');
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleAssigneeChange = async (assigneeId: string) => {
    if (!detailIncident || !canManage) return;
    setUpdatingAssignee(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await authorizedFetch<{ incident: Incident }>(`/incidents/${detailIncident.id}`, {
        method: 'PATCH',
        body: { assigneeId: assigneeId || null },
      });
      setDetailIncident(res.incident);
      onIncidentUpdated(res.incident);
      setActionSuccess(
        res.incident.assignee === 'Unassigned'
          ? 'Incident unassigned.'
          : `Assigned incident to ${res.incident.assignee}.`,
      );
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to reassign incident.');
    } finally {
      setUpdatingAssignee(false);
    }
  };

  const handleAddComment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detailIncident || !commentBody.trim()) return;
    setPostingComment(true);
    setCommentError(null);
    setActionSuccess(null);

    try {
      const res = await authorizedFetch<{ comment: IncidentComment }>(
        `/incidents/${detailIncident.id}/comments`,
        {
          method: 'POST',
          body: {
            body: commentBody.trim(),
            isInternal: canManage ? isInternalNote : false,
          },
        },
      );
      if (res?.comment) {
        setComments((prev) => [...prev, res.comment]);
      }
      setCommentBody('');
      setIsInternalNote(false);
      setActionSuccess(
        res?.comment?.isInternal ? 'Internal SOC note added.' : 'Investigation comment posted.',
      );
    } catch (err) {
      setCommentError(err instanceof ApiError ? err.message : 'Failed to post comment.');
    } finally {
      setPostingComment(false);
    }
  };

  const handleDeleteIncident = async () => {
    if (!detailIncident || !canDelete) return;
    setDeleting(true);
    setActionError(null);
    try {
      await authorizedFetch<{ message: string; id: string }>(`/incidents/${detailIncident.id}`, {
        method: 'DELETE',
      });
      const label = detailIncident.incidentCode || detailIncident.id;
      onIncidentDeleted?.(detailIncident.id, label);
      onClose();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to delete incident.');
      setDeleting(false);
    }
  };

  const activeIncident = detailIncident ?? incident;
  const displayCode = activeIncident?.incidentCode ?? activeIncident?.id ?? '';

  return (
    <SlideOverDrawer
      open={Boolean(activeIncident)}
      onClose={onClose}
      title={activeIncident?.title ?? ''}
      subtitle={activeIncident ? `${displayCode} · ${activeIncident.mitreTactic}` : ''}
    >
      {activeIncident && (
        <div className="space-y-6">
          {actionSuccess && (
            <div
              role="status"
              className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-200"
            >
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              <span>{actionSuccess}</span>
            </div>
          )}

          {(actionError || detailError) && (
            <div
              role="alert"
              className="flex items-center justify-between gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200"
            >
              <span className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                {actionError || detailError}
              </span>
              {detailError && (
                <button
                  type="button"
                  onClick={() => void loadIncidentDetail(activeIncident.id)}
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-400/30 px-2 py-1 text-[11px] font-medium hover:bg-rose-500/20"
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  Retry
                </button>
              )}
            </div>
          )}

          <div className="grid grid-cols-2 gap-4 border-b border-slate-800 pb-5 text-xs">
            <div>
              <p className="text-slate-400">Severity</p>
              <div className="mt-1">
                <SeverityText severity={activeIncident.severity} />
              </div>
            </div>
            <div>
              <p className="text-slate-400">Status</p>
              <div className="mt-1">
                <IncidentStatusText status={activeIncident.status} />
              </div>
            </div>
            <div>
              <p className="text-slate-400">Affected Asset</p>
              <p className="mt-1 font-mono text-slate-200">{activeIncident.affectedAsset}</p>
            </div>
            <div>
              <p className="text-slate-400">Source IP</p>
              <p className="mt-1 font-mono text-slate-200">{activeIncident.sourceIp}</p>
            </div>
            <div>
              <p className="text-slate-400">Assigned Analyst</p>
              <p className="mt-1 text-slate-200">{activeIncident.assignee}</p>
            </div>
            <div>
              <p className="text-slate-400">Reported By</p>
              <p className="mt-1 text-slate-200">{activeIncident.reportedBy}</p>
            </div>
            <div>
              <p className="text-slate-400">Vector</p>
              <p className="mt-1 text-slate-200">{activeIncident.vector}</p>
            </div>
            <div>
              <p className="text-slate-400">SLA Window</p>
              <p className="mt-1 font-mono text-cyan-300">{activeIncident.slaRemaining}</p>
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold text-slate-300">Investigation Summary</h3>
            <p className="mt-2 whitespace-pre-line text-sm text-slate-300 leading-relaxed">
              {activeIncident.summary}
            </p>
          </div>

          {canManage && (
            <div className="space-y-4 border-t border-slate-800 pt-5">
              <div>
                <h3 className="text-xs font-semibold text-slate-300 mb-2.5">
                  Update Response Status
                </h3>
                <div className="grid grid-cols-2 gap-2">
                  {(['Open', 'Investigating', 'Contained', 'Resolved'] as const).map((status) => (
                    <button
                      key={status}
                      type="button"
                      disabled={updatingStatus}
                      onClick={() => void handleStatusChange(status)}
                      className={`rounded-xl border px-3 py-2.5 text-xs font-medium transition-colors disabled:opacity-50 ${
                        activeIncident.status === status
                          ? 'border-cyan-400/50 bg-cyan-500/15 text-cyan-200'
                          : 'border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-600'
                      }`}
                    >
                      {status}
                    </button>
                  ))}
                </div>
              </div>

              {assignableAnalysts.length > 0 && (
                <div>
                  <label
                    htmlFor="drawer-assign-analyst"
                    className="block text-xs font-semibold text-slate-300 mb-1.5"
                  >
                    Reassign Responder
                  </label>
                  <select
                    id="drawer-assign-analyst"
                    value={activeIncident.assigneeId ?? ''}
                    disabled={updatingAssignee}
                    onChange={(e) => void handleAssigneeChange(e.target.value)}
                    className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2 text-xs text-white focus:border-cyan-400 focus:outline-none disabled:opacity-50"
                  >
                    <option value="">Unassigned</option>
                    {assignableAnalysts.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.fullName} ({a.role})
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>
          )}

          {/* Investigation Comments Timeline */}
          <div className="border-t border-slate-800 pt-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <MessageSquare className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                Investigation Comments ({comments.length})
              </h3>
            </div>

            {loadingDetail && (
              <div className="space-y-2.5 animate-pulse">
                <div className="h-14 rounded-xl bg-slate-900/70 border border-slate-800" />
                <div className="h-14 rounded-xl bg-slate-900/70 border border-slate-800" />
              </div>
            )}

            {!loadingDetail && comments.length === 0 && (
              <p className="rounded-xl border border-slate-800/80 bg-slate-900/40 px-4 py-4 text-xs text-slate-400">
                No investigation updates logged yet. Add a comment below to record findings.
              </p>
            )}

            {!loadingDetail && comments.length > 0 && (
              <div className="space-y-2.5">
                {comments.map((comment) => (
                  <div
                    key={comment.id}
                    className={`rounded-xl border p-3.5 text-xs ${
                      comment.isInternal
                        ? 'border-amber-500/30 bg-amber-500/5'
                        : 'border-slate-800 bg-slate-900/60'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-semibold text-slate-100 truncate">
                          {comment.authorName}
                        </span>
                        <span className="text-[11px] text-slate-400">{comment.authorRole}</span>
                        {comment.isInternal && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                            <Lock className="h-2.5 w-2.5" aria-hidden="true" />
                            Internal SOC
                          </span>
                        )}
                      </div>
                      <span className="font-mono text-[11px] text-slate-500 shrink-0">
                        {formatCommentTimestamp(comment.createdAt)}
                      </span>
                    </div>
                    <p className="mt-2 whitespace-pre-line text-slate-200 leading-relaxed">
                      {comment.body}
                    </p>
                  </div>
                ))}
              </div>
            )}

            <form onSubmit={handleAddComment} className="space-y-2.5">
              {commentError && (
                <div
                  role="alert"
                  className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
                >
                  {commentError}
                </div>
              )}

              <label htmlFor="incident-comment-input" className="sr-only">
                Add investigation comment
              </label>
              <textarea
                id="incident-comment-input"
                rows={3}
                value={commentBody}
                onChange={(e) => setCommentBody(e.target.value)}
                placeholder={
                  canManage
                    ? 'Add triage notes, containment steps, or requester update...'
                    : 'Add additional context or follow-up observations...'
                }
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-xs text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
                required
              />

              <div className="flex items-center justify-between gap-3">
                {canManage ? (
                  <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={isInternalNote}
                      onChange={(e) => setIsInternalNote(e.target.checked)}
                      className="h-4 w-4 rounded border-slate-700 bg-slate-900 accent-amber-400"
                    />
                    Internal SOC note (hidden from employees)
                  </label>
                ) : (
                  <span className="text-[11px] text-slate-500">
                    Visible to assigned CyberGuard SOC responders
                  </span>
                )}

                <button
                  type="submit"
                  disabled={postingComment || !commentBody.trim()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-3.5 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-400 disabled:opacity-50"
                >
                  <Send className="h-3.5 w-3.5" aria-hidden="true" />
                  {postingComment ? 'Posting...' : 'Post Comment'}
                </button>
              </div>
            </form>
          </div>

          {canDelete && (
            <div className="border-t border-slate-800 pt-4 flex items-center justify-between gap-3">
              {!confirmDelete ? (
                <button
                  type="button"
                  onClick={() => setConfirmDelete(true)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Delete Incident
                </button>
              ) : (
                <div className="flex items-center gap-2 w-full justify-between rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2">
                  <span className="text-xs text-rose-200">
                    Permanently delete {displayCode}?
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setConfirmDelete(false)}
                      disabled={deleting}
                      className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:text-white"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={deleting}
                      onClick={() => void handleDeleteIncident()}
                      className="rounded-lg bg-rose-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                    >
                      {deleting ? 'Deleting...' : 'Confirm Delete'}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </SlideOverDrawer>
  );
};
