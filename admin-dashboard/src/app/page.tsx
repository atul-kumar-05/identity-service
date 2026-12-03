"use client";

import React, { useState } from "react";

const API_BASE = process.env.NEXT_PUBLIC_IDENTITY_API_URL ?? "http://localhost:8080";

export default function AdminDashboardPage() {
  const [token, setToken] = useState("");
  const [users, setUsers] = useState<Array<{ id: string; email: string; status: string }>>([]);
  const [clients, setClients] = useState<Array<{ id: string; client_id: string; name: string; client_type: string }>>([]);
  const [error, setError] = useState<string | null>(null);

  async function loadAdminData() {
    setError(null);
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const [uRes, cRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/admin/users`, { headers }),
        fetch(`${API_BASE}/api/v1/admin/clients`, { headers }),
      ]);
      if (!uRes.ok || !cRes.ok) {
        throw new Error("Unauthorized or failed to fetch IAM resources");
      }
      setUsers(await uRes.json());
      setClients(await cRes.json());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    }
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 p-8">
      <div className="max-w-5xl mx-auto space-y-6">
        <header className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div>
            <h1 className="text-2xl font-bold">Identity Platform Admin</h1>
            <p className="text-sm text-slate-400">Manage users, OAuth 2.0 clients, roles, and signing keys</p>
          </div>
        </header>

        <section className="bg-slate-900 border border-slate-800 rounded-lg p-4 flex gap-3">
          <input
            type="password"
            placeholder="Paste Admin Bearer Token (or sign in via OIDC PKCE)"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            className="flex-1 bg-slate-950 border border-slate-700 rounded px-3 py-2 text-sm"
          />
          <button
            onClick={loadAdminData}
            className="bg-indigo-600 hover:bg-indigo-500 px-4 py-2 rounded text-sm font-medium"
          >
            Load IAM State
          </button>
        </section>

        {error && <div className="bg-red-950/60 border border-red-800 text-red-200 p-3 rounded text-sm">{error}</div>}

        <div className="grid md:grid-cols-2 gap-6">
          <section className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <h2 className="font-semibold mb-3">Users ({users.length})</h2>
            <ul className="space-y-2 text-sm">
              {users.map((u) => (
                <li key={u.id} className="flex justify-between border-b border-slate-800 pb-1">
                  <span>{u.email}</span>
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-800">{u.status}</span>
                </li>
              ))}
            </ul>
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <h2 className="font-semibold mb-3">OAuth Clients ({clients.length})</h2>
            <ul className="space-y-2 text-sm">
              {clients.map((c) => (
                <li key={c.id} className="flex justify-between border-b border-slate-800 pb-1">
                  <span>{c.name} ({c.client_id})</span>
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-800">{c.client_type}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </div>
    </main>
  );
}
