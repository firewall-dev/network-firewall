import { useEffect, useState } from 'react'
import { AlertTriangle, ArrowLeft, Globe, RefreshCw, Shield, X } from 'lucide-react'

type Agent = {
  id: string
  backend_type: string
  capabilities: string[]
  last_seen: string
  status: Record<string, unknown>
}

type OwnershipEntry = {
  owner: string | null
  agents: string[]
  active_agents?: string[]
  stale_agents?: string[]
  conflict: boolean
  override?: string | null
}

type Ownership = { [capability: string]: OwnershipEntry }

const DEFAULT_STALE_MS = 5 * 60 * 1000

async function api(url: string, init?: RequestInit) {
  const response = await fetch(url, init)
  const text = await response.text()
  let data: Record<string, unknown> = {}
  try {
    data = text ? (JSON.parse(text) as Record<string, unknown>) : {}
  } catch {
    data = {}
  }
  if (!response.ok) {
    const message = typeof data.error === 'string' && data.error ? data.error : `Request failed (${response.status})`
    throw new Error(message)
  }
  return data
}

function splitCapability(key: string): { name: string; lanId?: string } {
  const idx = key.indexOf(':')
  if (idx === -1) return { name: key }
  const lanId = key.slice(idx + 1).trim()
  return lanId ? { name: key.slice(0, idx), lanId } : { name: key.slice(0, idx) }
}

function parseLastSeenMs(value: string): number | null {
  if (!value) return null
  const normalized = value.includes('T') ? value : value.replace(' ', 'T')
  const withZone = /[zZ]|[+-]\d{2}:?\d{2}$/.test(normalized) ? normalized : `${normalized}Z`
  const ms = Date.parse(withZone)
  return Number.isNaN(ms) ? null : ms
}

function formatLastSeen(value: string): string {
  const ms = parseLastSeenMs(value)
  if (ms === null) return value || 'Unknown'
  const diffSeconds = Math.max(0, Math.floor((Date.now() - ms) / 1000))
  let ago = `${diffSeconds}s ago`
  if (diffSeconds >= 86400) ago = `${Math.floor(diffSeconds / 86400)}d ago`
  else if (diffSeconds >= 3600) ago = `${Math.floor(diffSeconds / 3600)}h ago`
  else if (diffSeconds >= 60) ago = `${Math.floor(diffSeconds / 60)}m ago`
  return `${value} (${ago})`
}

function ownershipStatus(entry: OwnershipEntry): { label: string; className: string } {
  if (entry.conflict) return { label: 'Conflict', className: 'badge conflict-badge' }
  if (entry.override) {
    return entry.owner
      ? { label: 'Admin override', className: 'badge override-badge' }
      : { label: 'Override (stale)', className: 'badge stale-badge' }
  }
  if (entry.owner) return { label: 'Default', className: 'badge allow' }
  return { label: 'Unassigned', className: 'badge stale-badge' }
}

export default function Agents({ onBack }: { onBack: () => void }) {
  const [agents, setAgents] = useState<Agent[]>([])
  const [ownership, setOwnership] = useState<Ownership>({})
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionError, setActionError] = useState('')
  const [busyCap, setBusyCap] = useState<string | null>(null)

  const staleFromOwnership = new Set(
    Object.values(ownership).flatMap((entry) => entry.stale_agents ?? []),
  )
  const isAgentStale = (agent: Agent) => {
    if (staleFromOwnership.has(agent.id)) return true
    const ms = parseLastSeenMs(agent.last_seen)
    return ms !== null && Date.now() - ms > DEFAULT_STALE_MS
  }

  const capabilityEntries = Object.entries(ownership).sort(([a], [b]) => a.localeCompare(b))
  const conflicts = capabilityEntries.filter(([, entry]) => entry.conflict)
  const ownedBy = (agentId: string) =>
    capabilityEntries
      .filter(([, entry]) => entry.owner === agentId)
      .map(([capability]) => capability)

  const loadData = async () => {
    const [agentResult, ownerResult] = await Promise.allSettled([
      api('/api/agents'),
      api('/api/agents/ownership'),
    ])
    const errors: string[] = []
    if (agentResult.status === 'fulfilled') {
      setAgents((agentResult.value.agents as Agent[]) ?? [])
    } else {
      errors.push(agentResult.reason instanceof Error ? agentResult.reason.message : 'Could not load agents')
    }
    if (ownerResult.status === 'fulfilled') {
      setOwnership((ownerResult.value.ownership as Ownership) ?? {})
    } else {
      errors.push(ownerResult.reason instanceof Error ? ownerResult.reason.message : 'Could not load capability ownership')
    }
    setError(errors.join(' · '))
  }

  useEffect(() => {
    let cancelled = false
    async function init() {
      try {
        await loadData()
      } finally {
        if (!cancelled) setLoading(false)
      }
    }
    void init()
    return () => {
      cancelled = true
    }
  }, [])

  const refresh = async () => {
    setLoading(true)
    setError('')
    try {
      await loadData()
    } finally {
      setLoading(false)
    }
  }

  const setOwner = async (capabilityKey: string, agentId: string) => {
    if (!agentId) return
    const { name, lanId } = splitCapability(capabilityKey)
    setBusyCap(capabilityKey)
    setActionError('')
    try {
      const payload: Record<string, string> = { agent_id: agentId }
      if (lanId) payload.lan_id = lanId
      await api(`/api/capabilities/${encodeURIComponent(name)}/owner`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      await loadData()
    } catch (e) {
      setActionError(e instanceof Error ? e.message : `Could not set owner for ${capabilityKey}`)
    } finally {
      setBusyCap(null)
    }
  }

  const clearOverride = async (capabilityKey: string) => {
    const { name, lanId } = splitCapability(capabilityKey)
    const query = lanId ? `?lan_id=${encodeURIComponent(lanId)}` : ''
    setBusyCap(capabilityKey)
    setActionError('')
    try {
      await api(`/api/capabilities/${encodeURIComponent(name)}/owner${query}`, {
        method: 'DELETE',
      })
      await loadData()
    } catch (e) {
      setActionError(e instanceof Error ? e.message : `Could not clear override for ${capabilityKey}`)
    } finally {
      setBusyCap(null)
    }
  }

  const sidebar = (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">K</div>
        <div>
          <b>KIRA</b>
          <small>NETWORK CONTROL</small>
        </div>
      </div>
      <div className="nav-label">WORKSPACE</div>
      <button className="nav" onClick={onBack}>
        <ArrowLeft size={17} />
        Overview
      </button>
      <div className="side-bottom">
        <div className="secure">
          <Globe size={16} />
          <span>
            Local access only
            <small>This PC · 127.0.0.1</small>
          </span>
        </div>
        <div className="version">
          KIRA MVP <span>v0.4</span>
        </div>
      </div>
    </aside>
  )

  if (loading && agents.length === 0 && capabilityEntries.length === 0) {
    return (
      <div className="app-shell">
        {sidebar}
        <main className="main">
          <div className="content agent-page">
            <div className="page-title">
              <div>
                <div className="eyebrow">AGENT CONTROL PLANE</div>
                <h1>Registered agents</h1>
                <p>Agents that have registered with the KIRA control plane.</p>
              </div>
            </div>
            <div className="notice agent-loading">
              <div className="notice-icon">
                <Globe size={18} />
              </div>
              <div>
                <b>Loading agents…</b>
              </div>
            </div>
          </div>
        </main>
      </div>
    )
  }

  return (
    <div className="app-shell">
      {sidebar}
      <main className="main">
        <header className="topbar">
          <div className="crumb">
            Workspace <span>/</span> Agents
          </div>
          <button className="button secondary" onClick={() => void refresh()} disabled={loading}>
            <RefreshCw size={15} />
            {loading ? 'Loading…' : 'Refresh'}
          </button>
        </header>
        <div className="content agent-page">
          <div className="page-title">
            <div>
              <div className="eyebrow">AGENT CONTROL PLANE</div>
              <h1>Registered agents</h1>
              <p>Inspect agent health and manage capability ownership overrides.</p>
            </div>
            <div className="agent-count">
              <b>{agents.length}</b>
              <span>AGENTS</span>
            </div>
          </div>

          {error && (
            <section className="notice agent-notice" role="alert">
              <div className="notice-icon">
                <AlertTriangle size={18} />
              </div>
              <div>
                <b>Could not load agents</b>
                <p>{error}</p>
              </div>
            </section>
          )}

          {actionError && (
            <section className="notice agent-notice" role="alert">
              <div className="notice-icon">
                <AlertTriangle size={18} />
              </div>
              <div className="agent-notice-body">
                <b>Ownership update failed</b>
                <p>{actionError}</p>
              </div>
              <button
                type="button"
                className="agent-dismiss"
                aria-label="Dismiss error"
                onClick={() => setActionError('')}
              >
                <X size={15} />
              </button>
            </section>
          )}

          {conflicts.length > 0 && (
            <section className="notice agent-conflict">
              <div className="notice-icon">
                <AlertTriangle size={18} />
              </div>
              <div>
                <b>Capability conflict detected</b>
                <p>
                  {conflicts
                    .map(([capability, entry]) => `${capability} claimed by ${entry.agents.join(', ')}`)
                    .join(' · ')}
                  . Nobody runs a conflicted capability until an owner is assigned below.
                </p>
              </div>
            </section>
          )}

          {capabilityEntries.length > 0 && (
            <section className="panel agent-table-panel">
              <div className="panel-head agent-panel-head">
                <div>
                  <div className="section-icon">
                    <Shield size={16} />
                  </div>
                  <div>
                    <h2>Capability ownership</h2>
                    <p>Overrides take priority over defaults; stale agents never receive ownership.</p>
                  </div>
                </div>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>CAPABILITY</th>
                      <th>OWNER</th>
                      <th>STATUS</th>
                      <th>ASSIGN OWNER</th>
                    </tr>
                  </thead>
                  <tbody>
                    {capabilityEntries.map(([capability, entry]) => {
                      const status = ownershipStatus(entry)
                      const isBusy = busyCap === capability
                      const staleSet = new Set(entry.stale_agents ?? [])
                      const selectedValue = entry.override ?? ''
                      return (
                        <tr key={capability}>
                          <td className="domain-cell">{capability}</td>
                          <td>
                            {entry.owner ? (
                              <span className="agent-owner-name">{entry.owner}</span>
                            ) : (
                              <span className="muted">
                                {entry.override ? `${entry.override} (stale)` : 'Unassigned'}
                              </span>
                            )}
                          </td>
                          <td>
                            <span className={status.className}>{status.label}</span>
                          </td>
                          <td>
                            <div className="owner-controls">
                              <select
                                className="owner-select"
                                aria-label={`Select owner for ${capability}`}
                                value={selectedValue}
                                disabled={isBusy || entry.agents.length === 0}
                                onChange={(e) => {
                                  const next = e.target.value
                                  if (next) void setOwner(capability, next)
                                  else if (entry.override) void clearOverride(capability)
                                }}
                              >
                                <option value="">Auto (default)</option>
                                {entry.agents.map((agentId) => (
                                  <option key={agentId} value={agentId}>
                                    {staleSet.has(agentId) ? `${agentId} (stale)` : agentId}
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                className="button secondary owner-clear"
                                disabled={isBusy || !entry.override}
                                onClick={() => void clearOverride(capability)}
                              >
                                Clear override
                              </button>
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {agents.length === 0 && !error && (
            <section className="panel agent-empty">
              <Globe size={28} />
              <h2>No registered agents</h2>
              <p>Agents appear here after they POST to /api/agents/register with a valid bearer token.</p>
            </section>
          )}

          {agents.length > 0 && (
            <section className="panel agent-table-panel">
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>AGENT ID</th>
                      <th>BACKEND</th>
                      <th>CAPABILITIES</th>
                      <th>OWNS</th>
                      <th>LAST SEEN</th>
                    </tr>
                  </thead>
                  <tbody>
                    {agents.map((agent) => {
                      const stale = isAgentStale(agent)
                      const owned = ownedBy(agent.id)
                      return (
                        <tr key={agent.id} className={stale ? 'agent-row-stale' : undefined}>
                          <td className="domain-cell">
                            <span className="agent-id-cell">
                              {agent.id}
                              {stale && <span className="badge stale-badge">Stale</span>}
                            </span>
                          </td>
                          <td>
                            <span className="type-label">{agent.backend_type}</span>
                          </td>
                          <td className="capabilities-cell">
                            {agent.capabilities.length === 0 ? (
                              <span className="muted">—</span>
                            ) : (
                              agent.capabilities.join(', ')
                            )}
                          </td>
                          <td>{owned.length === 0 ? <span className="muted">—</span> : owned.join(', ')}</td>
                          <td className="muted" title={agent.last_seen}>
                            {formatLastSeen(agent.last_seen)}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <footer>
            KIRA Network Firewall <span>·</span> Agent control plane <span>·</span> Local development preview
          </footer>
        </div>
      </main>
    </div>
  )
}
