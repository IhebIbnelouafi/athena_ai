import { humanize } from '../ui'

export default function RiskDetails({ report }) {
  if (!report.policy_version || report.policy_version === 'legacy') {
    return <p className="card__note">Historical report: generated before V2 scoring. Reanalyze to obtain evidence contributions and coverage.</p>
  }
  const contributions = Object.entries(report.risk_breakdown || {})
  const rawScore = contributions.reduce((total, [, points]) => total + points, 0)
  return <>
    <section className="card">
      <header className="card__header"><h3>Evidence-based risk assessment</h3></header>
      <div className="card__body">
        <div className="risk-summary-grid">
          <div><p className="eyebrow">Evidence confidence</p><strong>{report.confidence}</strong></div>
          <div><p className="eyebrow">Investigation coverage</p><strong>{report.coverage}</strong></div>
          <div><p className="eyebrow">Policy</p><strong>{report.policy_version}</strong></div>
        </div>
        <p className="muted">Provisional policy, not a calibrated probability. Related signals are counted once per category. Confidence describes evidence strength, not guaranteed accuracy.</p>
        {contributions.length ? <div className="distribution">{contributions.map(([name, points]) =>
          <div key={name}><div className="distribution-label"><span>{humanize(name)}</span><strong>+{points}</strong></div><div className="distribution-track"><span style={{width:`${Math.min(points,100)}%`,background:'var(--gold, #c6a462)'}}/></div></div>
        )}</div> : <p className="muted">No scored indicators were observed.</p>}
        {rawScore > 100 && <p className="card__note">Raw contributions total {rawScore}; displayed risk is capped at 100.</p>}
        {!!report.limitations?.length && <><h4>Investigation limitations</h4><ul className="reasons">{report.limitations.map((item,i)=><li key={i}>{item}</li>)}</ul></>}
      </div>
    </section>
    {!!report.analyst_opinions?.length && <section className="card">
      <header className="card__header"><h3>AI advisory assessments</h3></header>
      <div className="card__body"><p className="muted">Independent model opinions. Input excerpts match the supplied text; interpretations are not independently verified.</p>
        {report.analyst_opinions.map((opinion,i)=><div className="analyst-opinion" key={i}>
          <div className="distribution-label"><strong>{opinion.model}</strong><span className="chip">{opinion.label}</span></div>
          {opinion.evidence_quotes?.length ? <ul className="reasons">{opinion.evidence_quotes.map((quote,j)=><li key={j}><code>{quote}</code></li>)}</ul> : <p className="muted">No exact input excerpts supplied by this model.</p>}
          {!!opinion.notes?.length && <details className="disclosure"><summary>Model interpretation (unverified)</summary><ul className="reasons">{opinion.notes.map((note,j)=><li key={j}>{note}</li>)}</ul></details>}
        </div>)}
      </div>
    </section>}
    <section className="card"><header className="card__header"><h3>Recommended precautions</h3></header><div className="card__body"><p>{report.verdict.label==='safe'?'No high-risk verdict was reached. Verify unexpected requests and navigate independently to trusted services.':'Avoid interacting with the submitted links or files. Confirm the request through a trusted independent channel before sharing information or making payments.'}</p></div></section>
  </>
}
