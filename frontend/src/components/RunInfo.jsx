import { humanize } from '../ui'
import CopyButton from './CopyButton'
export default function RunInfo({report}) {
 const times=Object.entries(report.timings||{}), total=times.reduce((sum,[,s])=>sum+s,0)
 return <section className="card"><header className="card__header"><h3 className="card__title">Pipeline execution</h3></header><div className="card__body"><p className="runinfo">{report.cached?'Cached result · original execution':'Recorded execution'} · {report.model||'Rules'} · {total.toFixed(2)} s · {report.loops} analysis loops</p><p className="card__note">Recorded node timings, not a live progress trace. Repeated nodes are aggregated by the backend.</p><div className="pipeline">{times.map(([name,s])=><div key={name}><span>{humanize(name)}</span><span>{s.toFixed(2)} s</span><div className="pipeline-track"><div style={{width:`${total?100*s/total:0}%`}}/></div></div>)}</div>{report.sha256&&<div className="fingerprint"><p className="eyebrow">SHA-256 fingerprint</p><code>{report.sha256}</code><CopyButton value={report.sha256}/></div>}</div></section>
}
