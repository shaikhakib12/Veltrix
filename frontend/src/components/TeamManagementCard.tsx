import { useEffect, useState, useCallback } from 'react';
import {
  Users,
  UserPlus,
  RefreshCw,
  AlertCircle,
  CheckCircle2,
  X,
  KeyRound,
  Ban,
  ShieldCheck,
} from 'lucide-react';
import {
  fetchOrgUsers,
  createOrgUser,
  updateOrgUser,
  type OrgMemberSummary,
} from '../lib/api/endpoints';
import { Badge, Button, Card } from './ui/primitives';

interface TeamManagementCardProps {
  currentUserId?: string;
  currentRole: string;
}

const ROLE_OPTIONS = [
  { value: 'ORG_ADMIN', label: 'ORG_ADMIN' },
  { value: 'SECURITY_ANALYST', label: 'SECURITY_ANALYST' },
  { value: 'READ_ONLY_VIEWER', label: 'READ_ONLY_VIEWER' },
] as const;

function generateTempPassword(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*';
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => chars[b % chars.length]).join('');
}

export function TeamManagementCard({ currentUserId, currentRole }: TeamManagementCardProps) {
  const canManage = currentRole === 'ORG_ADMIN' || currentRole === 'SUPER_ADMIN';
  const [members, setMembers] = useState<OrgMemberSummary[]>([]);
  const [loading, setLoading] = useState(canManage);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);

  const [isAddOpen, setIsAddOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [form, setForm] = useState({
    email: '',
    password: '',
    username: '',
    role: 'SECURITY_ANALYST' as 'ORG_ADMIN' | 'SECURITY_ANALYST' | 'READ_ONLY_VIEWER',
  });

  const loadMembers = useCallback(async () => {
    if (!canManage) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetchOrgUsers();
      setMembers(res.data.items);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to load team members.');
    } finally {
      setLoading(false);
    }
  }, [canManage]);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setFormError(null);
    setNotice(null);
    try {
      const res = await createOrgUser({
        email: form.email.trim(),
        password: form.password,
        username: form.username.trim() || undefined,
        role: form.role,
      });
      setNotice({
        tone: 'success',
        text: `Created '${res.data.email}' as ${res.data.role}. Share their temporary password securely so they can sign in.`,
      });
      setForm({ email: '', password: '', username: '', role: 'SECURITY_ANALYST' });
      setIsAddOpen(false);
      await loadMembers();
    } catch (err: unknown) {
      setFormError(err instanceof Error ? err.message : 'Failed to create user.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRoleChange = async (member: OrgMemberSummary, newRole: OrgMemberSummary['role']) => {
    if (member.role === newRole) return;
    setBusyUserId(member.userId);
    setNotice(null);
    try {
      await updateOrgUser(member.userId, { role: newRole });
      setNotice({ tone: 'success', text: `Updated ${member.email || member.username} role to ${newRole}.` });
      await loadMembers();
    } catch (err: unknown) {
      setNotice({ tone: 'error', text: err instanceof Error ? err.message : 'Role update failed.' });
    } finally {
      setBusyUserId(null);
    }
  };

  const handleToggleStatus = async (member: OrgMemberSummary) => {
    const nextStatus = member.status === 'SUSPENDED' ? 'ACTIVE' : 'SUSPENDED';
    setBusyUserId(member.userId);
    setNotice(null);
    try {
      await updateOrgUser(member.userId, { status: nextStatus });
      setNotice({
        tone: 'success',
        text: `${member.email || member.username} is now ${nextStatus}.`,
      });
      await loadMembers();
    } catch (err: unknown) {
      setNotice({ tone: 'error', text: err instanceof Error ? err.message : 'Status update failed.' });
    } finally {
      setBusyUserId(null);
    }
  };

  return (
    <Card className="lg:col-span-2 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-3">
        <div className="flex items-center gap-2">
          <Users className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-white">Team Members Directory</h2>
          {canManage && (
            <span className="rounded bg-white/5 px-2 py-0.5 font-mono text-[11px] text-zinc-400">
              {members.length} {members.length === 1 ? 'User' : 'Users'}
            </span>
          )}
        </div>
        {canManage && (
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" icon={RefreshCw} onClick={() => void loadMembers()}>
              Refresh
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon={UserPlus}
              onClick={() => {
                setFormError(null);
                setIsAddOpen(true);
              }}
            >
              Add User
            </Button>
          </div>
        )}
      </div>

      {notice && (
        <div
          role={notice.tone === 'error' ? 'alert' : 'status'}
          className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-xs ${
            notice.tone === 'success'
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
              : 'border-red-500/30 bg-red-500/10 text-red-200'
          }`}
        >
          {notice.tone === 'success' ? (
            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
          ) : (
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {!canManage ? (
        <div className="rounded-lg border border-white/10 bg-black/30 px-4 py-6 text-center text-xs text-zinc-400">
          Only <strong className="text-zinc-200">ORG_ADMIN</strong> operators can view and manage organization members.
        </div>
      ) : loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-xs text-zinc-400">
          <RefreshCw className="h-4 w-4 animate-spin" />
          <span>Loading team members…</span>
        </div>
      ) : error ? (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-3 text-xs text-amber-100">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>{error}</span>
        </div>
      ) : members.length === 0 ? (
        <div className="rounded-lg border border-white/10 bg-black/30 px-4 py-8 text-center text-xs text-zinc-400">
          No members found yet. Click <strong className="text-white">Add User</strong> to invite your first teammate.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 font-mono text-[10px] uppercase text-zinc-500">
              <tr>
                <th className="pb-2">Member</th>
                <th className="pb-2">Role</th>
                <th className="pb-2">Status</th>
                <th className="pb-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5 text-zinc-300">
              {members.map((member) => {
                const isSelf = member.userId === currentUserId;
                const isBusy = busyUserId === member.userId;
                return (
                  <tr key={member.userId}>
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-white">
                        {member.username}{' '}
                        {isSelf && <span className="text-[10px] text-emerald-400">(You)</span>}
                      </div>
                      <div className="font-mono text-[11px] text-zinc-400">
                        {member.email || member.userId}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      {member.role === 'SUPER_ADMIN' || isSelf ? (
                        <Badge tone="info">{member.role}</Badge>
                      ) : (
                        <select
                          aria-label={`Role for ${member.email || member.username}`}
                          value={member.role}
                          disabled={isBusy}
                          onChange={(e) =>
                            void handleRoleChange(member, e.target.value as OrgMemberSummary['role'])
                          }
                          className="rounded-md border border-white/10 bg-zinc-950 px-2 py-1 font-mono text-[11px] text-zinc-100 focus:border-emerald-400 focus:outline-none disabled:opacity-50"
                        >
                          {ROLE_OPTIONS.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </select>
                      )}
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge tone={member.status === 'ACTIVE' ? 'success' : 'medium'}>
                        {member.status}
                      </Badge>
                    </td>
                    <td className="py-2.5 text-right">
                      {!isSelf && member.role !== 'SUPER_ADMIN' && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleToggleStatus(member)}
                          className="inline-flex items-center gap-1 rounded-md border border-white/10 px-2 py-1 text-[11px] font-medium text-zinc-300 hover:bg-white/10 hover:text-white disabled:opacity-50"
                        >
                          {member.status === 'SUSPENDED' ? (
                            <>
                              <ShieldCheck className="h-3 w-3 text-emerald-400" />
                              <span>Activate</span>
                            </>
                          ) : (
                            <>
                              <Ban className="h-3 w-3 text-amber-400" />
                              <span>Suspend</span>
                            </>
                          )}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Add User Modal */}
      {isAddOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="add-user-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setIsAddOpen(false);
          }}
        >
          <div className="w-full max-w-md overflow-hidden rounded-2xl border border-white/10 bg-[#0d1117] shadow-2xl">
            <div className="flex items-center justify-between border-b border-white/10 px-5 py-4">
              <h3 id="add-user-title" className="flex items-center gap-2 text-sm font-semibold text-white">
                <UserPlus className="h-4 w-4 text-emerald-400" />
                <span>Add Team Member</span>
              </h3>
              <button
                type="button"
                aria-label="Close add user modal"
                onClick={() => setIsAddOpen(false)}
                className="rounded-lg p-1 text-zinc-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={(e) => void handleCreate(e)} className="space-y-4 p-5 text-xs">
              {formError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-red-200"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
                  <span>{formError}</span>
                </div>
              )}

              <label className="block space-y-1">
                <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  Email Address
                </span>
                <input
                  type="email"
                  required
                  placeholder="teammate@company.com"
                  value={form.email}
                  onChange={(e) => setForm({ ...form, email: e.target.value })}
                  className="w-full rounded-lg border border-white/10 bg-zinc-950 px-3 py-2 text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-400 focus:outline-none"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  Username (optional)
                </span>
                <input
                  type="text"
                  placeholder="alice"
                  value={form.username}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  className="w-full rounded-lg border border-white/10 bg-zinc-950 px-3 py-2 text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-400 focus:outline-none"
                />
              </label>

              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    Temporary Password
                  </span>
                  <button
                    type="button"
                    onClick={() => setForm({ ...form, password: generateTempPassword() })}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-400 hover:text-emerald-300"
                  >
                    <KeyRound className="h-3 w-3" />
                    <span>Generate strong</span>
                  </button>
                </div>
                <input
                  type="text"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  placeholder="Minimum 8 characters"
                  value={form.password}
                  onChange={(e) => setForm({ ...form, password: e.target.value })}
                  className="w-full rounded-lg border border-white/10 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-400 focus:outline-none"
                />
              </div>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  Role
                </span>
                <select
                  value={form.role}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      role: e.target.value as 'ORG_ADMIN' | 'SECURITY_ANALYST' | 'READ_ONLY_VIEWER',
                    })
                  }
                  className="w-full rounded-lg border border-white/10 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-400 focus:outline-none"
                >
                  <option value="SECURITY_ANALYST">SECURITY_ANALYST — Scan, triage &amp; rules</option>
                  <option value="READ_ONLY_VIEWER">READ_ONLY_VIEWER — Read-only access</option>
                  <option value="ORG_ADMIN">ORG_ADMIN — Full org control</option>
                </select>
              </label>

              <div className="flex justify-end gap-2 border-t border-white/10 pt-3">
                <Button variant="secondary" size="sm" type="button" onClick={() => setIsAddOpen(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" type="submit" disabled={submitting}>
                  {submitting ? 'Creating…' : 'Create User'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </Card>
  );
}
