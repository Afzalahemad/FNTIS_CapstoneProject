import React, { useState, useEffect } from 'react';
import { userService } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { LoadingSpinner } from '../components/LoadingSpinner';
import {
  Users, UserPlus, Shield, CheckCircle2, AlertTriangle, Trash2, KeyRound, UserCheck, UserX
} from 'lucide-react';

export const UserManagementPage = () => {
  const { user: currentUser } = useAuth();
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newUser, setNewUser] = useState({
    username: '',
    email: '',
    full_name: '',
    password: '',
    role: 'ANALYST'
  });
  const [message, setMessage] = useState(null);

  const fetchUsers = async () => {
    try {
      const resp = await userService.list();
      setUsers(resp.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchUsers();
  }, []);

  const handleCreateUser = async (e) => {
    e.preventDefault();
    try {
      await userService.create(newUser);
      setMessage({ type: 'success', text: `User '${newUser.username}' created successfully.` });
      setShowCreateModal(false);
      setNewUser({ username: '', email: '', full_name: '', password: '', role: 'ANALYST' });
      fetchUsers();
    } catch (err) {
      setMessage({ type: 'error', text: err.response?.data?.detail || 'Failed to create user.' });
    }
  };

  const handleRoleChange = async (userId, newRole) => {
    try {
      await userService.update(userId, { role: newRole });
      setMessage({ type: 'success', text: 'User role updated.' });
      fetchUsers();
    } catch (err) {
      setMessage({ type: 'error', text: 'Failed to update user role.' });
    }
  };

  const handleToggleActive = async (userId, currentActive) => {
    try {
      await userService.update(userId, { is_active: !currentActive });
      setMessage({ type: 'info', text: `User account ${!currentActive ? 'activated' : 'deactivated'}.` });
      fetchUsers();
    } catch (err) {
      setMessage({ type: 'error', text: 'Failed to update user status.' });
    }
  };

  const handleDeleteUser = async (userId, username) => {
    if (!window.confirm(`Are you sure you want to delete user '${username}'?`)) return;
    try {
      await userService.deleteUser(userId);
      setMessage({ type: 'info', text: `User '${username}' deleted.` });
      fetchUsers();
    } catch (err) {
      setMessage({ type: 'error', text: err.response?.data?.detail || 'Failed to delete user.' });
    }
  };

  if (loading) {
    return <LoadingSpinner label="Loading Platform User Directory..." />;
  }

  return (
    <div className="space-y-6">
      <div className="pb-2 border-b border-[#1f293d] flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <Users className="w-5 h-5 text-cyan-400" />
            Operator Access & Role-Based Access Control
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Manage authorized SOC analysts, auditors, and administrators
          </p>
        </div>
        <button
          onClick={() => setShowCreateModal(true)}
          className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-xs transition shadow-lg shadow-cyan-600/20"
        >
          <UserPlus className="w-4 h-4" />
          <span>Add Operator</span>
        </button>
      </div>

      {message && (
        <div className={`p-3.5 rounded-xl text-xs flex items-center gap-2 border ${
          message.type === 'error' ? 'bg-red-500/10 border-red-500/30 text-red-400' : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
        }`}>
          {message.type === 'error' ? <AlertTriangle className="w-4 h-4 flex-shrink-0" /> : <CheckCircle2 className="w-4 h-4 flex-shrink-0" />}
          <span>{message.text}</span>
        </div>
      )}

      {/* Users Table */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="bg-[#161f30]/60 border-b border-[#1f293d] text-slate-400">
                <th className="py-2.5 px-3">ID</th>
                <th className="py-2.5 px-3">OPERATOR / USERNAME</th>
                <th className="py-2.5 px-3">FULL NAME</th>
                <th className="py-2.5 px-3">EMAIL</th>
                <th className="py-2.5 px-3">ROLE</th>
                <th className="py-2.5 px-3">ACCOUNT STATUS</th>
                <th className="py-2.5 px-3 text-right">ACTIONS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f293d]/60">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-[#161f30]/60 transition">
                  <td className="py-3 px-3 text-slate-400">#{u.id}</td>
                  <td className="py-3 px-3 text-cyan-400 font-bold">{u.username}</td>
                  <td className="py-3 px-3 text-white font-sans">{u.full_name || '-'}</td>
                  <td className="py-3 px-3 text-slate-300">{u.email}</td>
                  <td className="py-3 px-3">
                    <select
                      value={u.role}
                      disabled={u.username === 'admin'}
                      onChange={(e) => handleRoleChange(u.id, e.target.value)}
                      className="bg-[#161f30] border border-[#1f293d] rounded px-2 py-1 text-xs text-white focus:outline-none focus:border-cyan-500 disabled:opacity-50"
                    >
                      <option value="ADMIN">ADMIN</option>
                      <option value="ANALYST">ANALYST</option>
                      <option value="VIEWER">VIEWER</option>
                    </select>
                  </td>
                  <td className="py-3 px-3">
                    {u.is_active ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 text-xs">
                        <UserCheck className="w-3.5 h-3.5" /> Active
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-red-400 text-xs">
                        <UserX className="w-3.5 h-3.5" /> Inactive
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-3 text-right space-x-2">
                    {u.username !== 'admin' && (
                      <>
                        <button
                          onClick={() => handleToggleActive(u.id, u.is_active)}
                          className="px-2 py-1 rounded bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 text-[11px] transition"
                        >
                          {u.is_active ? 'Deactivate' : 'Activate'}
                        </button>
                        <button
                          onClick={() => handleDeleteUser(u.id, u.username)}
                          className="p-1 rounded text-slate-400 hover:text-red-400 transition"
                        >
                          <Trash2 className="w-4 h-4 inline" />
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create User Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="bg-[#111827] border border-[#1f293d] rounded-2xl w-full max-w-md p-6 shadow-2xl">
            <h3 className="text-base font-bold text-white mb-4 flex items-center gap-2">
              <UserPlus className="w-5 h-5 text-cyan-400" /> Register New Operator
            </h3>
            <form onSubmit={handleCreateUser} className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Username</label>
                <input
                  type="text"
                  required
                  value={newUser.username}
                  onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
                  className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
                <input
                  type="text"
                  value={newUser.full_name}
                  onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })}
                  className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={newUser.email}
                  onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
                  className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
                <input
                  type="password"
                  required
                  value={newUser.password}
                  onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
                  className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Role</label>
                <select
                  value={newUser.role}
                  onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
                  className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500"
                >
                  <option value="ANALYST">Security Analyst</option>
                  <option value="VIEWER">Viewer / Auditor</option>
                  <option value="ADMIN">System Administrator</option>
                </select>
              </div>

              <div className="flex gap-2 pt-3">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="flex-1 py-2 bg-[#161f30] hover:bg-[#1f293d] text-slate-300 text-xs font-semibold rounded-xl transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="flex-1 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold rounded-xl transition"
                >
                  Create User
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
