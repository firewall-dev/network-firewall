import { useEffect, useMemo, useState } from 'react'
import { Activity, ArrowDownToLine, ArrowUpFromLine } from 'lucide-react'

type Range = '24h' | '7d' | '30d'
type DeviceSummary = { id: number; name: string; profile: string; address: string; mac: string; upload_bytes: number; download_bytes: number }
type Sample = { time: string; upload_bytes: number; download_bytes: number }
type Result = { available: boolean; devices: DeviceSummary[]; samples: Sample[]; device?: DeviceSummary }
const ranges: Range[] = ['24h', '7d', '30d']
const formatBytes = (value: number) => { if (value < 1024) return `${value} B`; const units = ['KB', 'MB', 'GB', 'TB']; let size = value / 1024, index = 0; while (size >= 1024 && index < units.length - 1) { size /= 1024; index++ } return `${size.toFixed(1)} ${units[index]}` }

export default function TrafficUsage() {
  const [range, setRange] = useState<Range>('24h')
  const [devices, setDevices] = useState<DeviceSummary[]>([])
  const [deviceId, setDeviceId] = useState('')
  const [samples, setSamples] = useState<Sample[]>([])
  const [selected, setSelected] = useState<DeviceSummary>()
  const [available, setAvailable] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let live = true
    const load = async () => {
      try {
        const query = new URLSearchParams({ range })
        if (deviceId) query.set('device_id', deviceId)
        const response = await fetch(`/api/gateway/traffic?${query}`)
        const result = await response.json() as Result & { error?: string }
        if (!response.ok) throw new Error(result.error || 'Could not load traffic history')
        if (!live) return
        setDevices(result.devices); setSamples(result.samples); setSelected(result.device); setAvailable(result.available); setError('')
        if (!deviceId && result.devices.length) setDeviceId(String(result.devices[0].id))
      } catch (cause) { if (live) setError(cause instanceof Error ? cause.message : 'Could not load traffic history') }
      finally { if (live) setLoading(false) }
    }
    setLoading(true); void load()
    const timer = window.setInterval(() => void load(), 60_000)
    return () => { live = false; window.clearInterval(timer) }
  }, [range, deviceId])

  const totals = useMemo(() => samples.reduce((sum, point) => ({ up: sum.up + point.upload_bytes, down: sum.down + point.download_bytes }), { up: 0, down: 0 }), [samples])
  const chart = useMemo(() => {
    const width = 800, height = 220, pad = 28
    const max = Math.max(1, ...samples.flatMap(point => [point.upload_bytes, point.download_bytes]))
    const pointString = (key: 'upload_bytes' | 'download_bytes') => samples.map((point, index) => `${pad + (samples.length < 2 ? 0 : index * (width - 2 * pad) / (samples.length - 1))},${height - pad - point[key] / max * (height - 2 * pad)}`).join(' ')
    return { width, height, up: pointString('upload_bytes'), down: pointString('download_bytes') }
  }, [samples])

  return <section className="panel traffic-panel">
    <div className="traffic-head"><div><div className="section-icon"><Activity size={17}/></div><div><h2>Historical traffic</h2><p>Per-device usage collected by the Linux gateway every few minutes. Kept for 30 days.</p></div></div><div className="traffic-ranges" aria-label="Traffic history range">{ranges.map(value => <button key={value} className={range === value ? 'selected' : ''} onClick={() => setRange(value)}>{value}</button>)}</div></div>
    {!available && !loading ? <div className="lease-empty">Traffic history becomes available after the Linux gateway is updated and running.</div> : <>
      {devices.length > 0 && <div className="traffic-controls"><label htmlFor="traffic-device">DEVICE</label><select id="traffic-device" value={deviceId} onChange={event => setDeviceId(event.target.value)}>{devices.map(device => <option key={device.id} value={device.id}>{device.name || device.address || `Device ${device.id}`} · {device.profile}</option>)}</select></div>}
      {error ? <div className="lease-empty">{error}</div> : loading && !samples.length ? <div className="lease-empty">Loading traffic history…</div> : !selected ? <div className="lease-empty">No device traffic recorded for this period yet.</div> : <>
        <div className="traffic-totals"><div><ArrowUpFromLine size={15}/><span>Upload</span><b>{formatBytes(totals.up)}</b></div><div><ArrowDownToLine size={15}/><span>Download</span><b>{formatBytes(totals.down)}</b></div><small>{selected.name} · {selected.address || selected.mac}</small></div>
        <div className="traffic-chart"><svg viewBox={`0 0 ${chart.width} ${chart.height}`} role="img" aria-label={`Upload and download usage for ${selected.name}`}><line x1="28" y1="28" x2="772" y2="28"/><line x1="28" y1="110" x2="772" y2="110"/><line x1="28" y1="192" x2="772" y2="192"/><polyline className="upload-line" points={chart.up}/><polyline className="download-line" points={chart.down}/></svg><div className="traffic-legend"><span><i className="up-dot"/>Upload</span><span><i className="down-dot"/>Download</span><small>{range === '24h' ? '5 minute buckets' : 'Hourly totals'}</small></div></div>
      </>}
    </>}
  </section>
}
