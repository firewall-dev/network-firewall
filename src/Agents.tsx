import { useEffect, useState } from 'react'
import { AlertTriangle, ArrowLeft, Globe, RefreshCw } from 'lucide-react'

type Agent = { id: string; backend_type: string; capabilities: string[]; last_seen: string; status: Record<string, unknown> }
type Ownership = { [capability: string]: { owner: string | null; agents: string[]; conflict: boolean } }

async function api(url: string, init?: RequestInit) {
  const response = await fetch(url, init)
  const data = await response.json()
  if (!response.ok) throw Error(data.error || 'Request failed')
  return data
}

export default function Agents({ onBack }: { onBack: () => void }) {
  const [agents, setAgents] = useState<Agent[]>([])
  const [ownership, setOwnership] = useState<Ownership>({})
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const conflicts = Object.values(ownership).filter((entry) => entry.conflict)
  const ownedBy = (agentId: string) =>
    Object.entries(ownership)
      .filter(([, entry]) => entry.owner === agentId)
      .map(([capability]) => capability)

  useEffect(() => {
    let cancelled = false
    async function load() {
      try {
        const [agentData, ownerData] = await Promise.all([
          api('/api/agents'),
          api('/api/agents/ownership').catch(() => ({ ownership: {} })),
        ])
        if (cancelled) return
        setAgents(agentData.agents)
        setOwnership(ownerData.ownership)
      } catch (e) {
        if (cancelled) return
        setError(e instanceof Error ? e.message : 'Could not load agents')
      } finally {
        if (cancelled) return
        setLoading(false)
      }
    }
    void load()
    return () => { cancelled = true }
  }, [])

  const refresh = async () => {
    setLoading(true)
    setError('')
    try {
      const [agentData, ownerData] = await Promise.all([
        api('/api/agents'),
        api('/api/agents/ownership').catch(() => ({ ownership: {} })),
      ])
      setAgents(agentData.agents)
      setOwnership(ownerData.ownership)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load agents')
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return <div className="app-shell"><aside className="sidebar"><div className="brand"><div className="brand-mark">K</div><div><b>KIRA</b><small>NETWORK CONTROL</small></div></div><div className="nav-label">WORKSPACE</div><button className="nav" onClick={onBack}><ArrowLeft size={17}/>Overview</button><div className="side-bottom"><div className="secure"><Globe size={16}/><span>Local access only<small>This PC · 127.0.0.1</small></span></div><div className="version">KIRA MVP <span>v0.4</span></div></div></aside><main className="main"><div className="content agent-page"><div className="page-title"><div><div className="eyebrow">AGENT CONTROL PLANE</div><h1>Registered agents</h1><p>Agents that have registered with the KIRA control plane.</p></div></div><div className="notice agent-loading"><div className="notice-icon"><Globe size={18}/></div><div><b>Loading agents…</b></div></div></div></main></div>
  }
  return <div className="app-shell"><aside className="sidebar"><div className="brand"><div className="brand-mark">K</div><div><b>KIRA</b><small>NETWORK CONTROL</small></div></div><div className="nav-label">WORKSPACE</div><button className="nav" onClick={onBack}><ArrowLeft size={17}/>Overview</button><div className="side-bottom"><div className="secure"><Globe size={16}/><span>Local access only<small>This PC · 127.0.0.1</small></span></div><div className="version">KIRA MVP <span>v0.4</span></div></div></aside><main className="main"><header className="topbar"><div className="crumb">Workspace <span>/</span> Agents</div><button className="button secondary" onClick={()=>void refresh()}><RefreshCw size={15}/>{loading?'Loading…':'Refresh'}</button></header><div className="content agent-page"><div className="page-title"><div><div className="eyebrow">AGENT CONTROL PLANE</div><h1>Registered agents</h1><p>Agents that have registered with the KIRA control plane.</p></div><div className="agent-count"><b>{agents.length}</b><span>AGENTS</span></div></div>
  {error && <section className="notice agent-notice"><div className="notice-icon"><AlertTriangle size={18}/></div><div><b>Could not load agents</b><p>{error}</p></div></section>}
  {conflicts.length > 0 && <section className="notice agent-conflict"><div className="notice-icon"><AlertTriangle size={18}/></div><div><b>Capability conflict detected</b><p>{conflicts.map((entry)=>`${Object.keys(ownership).find((c)=>ownership[c]===entry)} claimed by ${entry.agents.join(', ')}`).join(' · ')}</p></div></section>}
  {agents.length === 0 && !error && <section className="panel agent-empty"><Globe size={28}/><h2>No registered agents</h2><p>Agents appear here after they POST to /api/agents/register with a valid bearer token.</p></section>}
  {agents.length > 0 && <section className="panel agent-table-panel"><div className="table-wrap"><table><thead><tr><th>AGENT ID</th><th>BACKEND</th><th>CAPABILITIES</th><th>OWNS</th><th>LAST SEEN</th></tr></thead><tbody>{agents.map((agent)=><tr key={agent.id}><td className="domain-cell">{agent.id}</td><td><span className="type-label">{agent.backend_type}</span></td><td className="capabilities-cell">{agent.capabilities.length === 0 ? <span className="muted">—</span> : agent.capabilities.join(', ')}</td><td>{ownedBy(agent.id).length === 0 ? <span className="muted">—</span> : ownedBy(agent.id).join(', ')}</td><td className="muted">{agent.last_seen}</td></tr>)}</tbody></table></div></section>}
  <footer>KIRA Network Firewall <span>·</span> Agent control plane <span>·</span> Local development preview</footer></div></main></div>
}
