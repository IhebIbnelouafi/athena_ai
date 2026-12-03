import { VerdictBadge } from './Badge'
import ScoreMeter from './ScoreMeter'
export default function VerdictCard({ report, headingRef }) {
  const result = report.verdict
  return <section className={`verdict verdict--${result.label}`}>
    <div className="verdict__head"><div><p className="eyebrow">Threat verdict</p><h2 id="report-title" ref={headingRef} tabIndex={-1} className="verdict__label">{result.label}</h2></div><VerdictBadge label={result.label} size="lg" /></div>
    <ScoreMeter score={result.risk_score} label={result.label} />
    <p className="card__note">Automated assessment, not a guarantee of safety. Verify unexpected requests independently.</p>
    {result.sources?.length > 0 && <div className="verdict__tags verdict__tags--sources">{result.sources.map(s=><span key={s}>{s}</span>)}</div>}
  </section>
}
