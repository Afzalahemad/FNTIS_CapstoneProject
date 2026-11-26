import React, { useState, useEffect } from 'react';
import { X, Send, MessageSquare, ShieldAlert } from 'lucide-react';
import { alertService } from '../services/api';

export const AlertNotesModal = ({ alert, onClose, onNoteAdded }) => {
  const [notes, setNotes] = useState([]);
  const [newNote, setNewNote] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (alert) {
      loadNotes();
    }
  }, [alert]);

  const loadNotes = async () => {
    try {
      setLoading(true);
      const resp = await alertService.getNotes(alert.id);
      setNotes(resp.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!newNote.trim()) return;

    try {
      setSubmitting(true);
      const resp = await alertService.addNote(alert.id, { note: newNote });
      setNotes([...notes, resp.data]);
      setNewNote('');
      if (onNoteAdded) onNoteAdded();
    } catch (err) {
      console.error(err);
    } finally {
      setSubmitting(false);
    }
  };

  if (!alert) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-[#111827] border border-[#1f293d] rounded-2xl w-full max-w-xl shadow-2xl overflow-hidden flex flex-col max-h-[85vh]">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#1f293d] flex items-center justify-between bg-[#161f30]">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-amber-500/10 text-amber-400 rounded-lg border border-amber-500/20">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                Analyst Notes: {alert.alert_id}
              </h3>
              <p className="text-xs text-slate-400">{alert.title}</p>
            </div>
          </div>
          <button onClick={onClose} className="p-1 rounded text-slate-400 hover:text-white">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Notes List */}
        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {loading ? (
            <p className="text-center text-xs text-slate-500 py-6">Loading triage timeline...</p>
          ) : notes.length === 0 ? (
            <div className="text-center py-8 text-slate-500 text-xs">
              <MessageSquare className="w-8 h-8 mx-auto mb-2 opacity-40" />
              No notes recorded yet. Add an analyst observation below.
            </div>
          ) : (
            notes.map((n) => (
              <div key={n.id} className="bg-[#0d131f] border border-[#1f293d] p-3.5 rounded-xl space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-cyan-400">{n.author_name}</span>
                  <span className="text-slate-500 font-mono text-[11px]">{new Date(n.created_at).toLocaleString()}</span>
                </div>
                <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-wrap">{n.note}</p>
              </div>
            ))
          )}
        </div>

        {/* Input Footer */}
        <form onSubmit={handleAddNote} className="p-4 border-t border-[#1f293d] bg-[#0d131f] flex gap-2">
          <input
            type="text"
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            placeholder="Add investigation triage notes..."
            className="flex-1 bg-[#161f30] border border-[#1f293d] rounded-xl px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
          <button
            type="submit"
            disabled={submitting || !newNote.trim()}
            className="px-4 py-2.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-xl font-medium text-sm flex items-center gap-1.5 transition"
          >
            <Send className="w-4 h-4" />
            Post
          </button>
        </form>
      </div>
    </div>
  );
};
