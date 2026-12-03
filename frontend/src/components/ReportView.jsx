import { useState } from "react"
import { downloadPdf } from "../api"
import { humanize } from '../ui'
import FindingsList from './FindingsList'
import KnowledgeList from './KnowledgeList'
import MessageDetails from './MessageDetails'
import RunInfo from './RunInfo'
import VerdictCard from './VerdictCard'
import RiskDetails from './RiskDetails'

function Summary({ verdict }) {
  const reasons = verdict.reasons || []
  const indicators = verdict.indicators || []

  return (
    <section className="card" aria-labelledby="summary-title">
      <header className="card__header">
        <h3 id="summary-title" className="card__title">
          Analyst summary
        </h3>
      </header>
      <div className="card__body summary">
        {reasons.length > 0 ? (
          <ol className="reasons">
            {reasons.map((reason, i) => (
              <li key={i}>{reason}</li>
            ))}
          </ol>
        ) : (
          <p className="muted">No written explanation was produced.</p>
        )}
        {indicators.length > 0 && (
          <div>
            <p className="eyebrow">Indicators</p>
            <ul className="chips">
              {indicators.map((tag, i) => (
                <li key={i} className="chip chip--neutral">
                  {humanize(tag)}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  )
}

// One complete investigation report. The same view is used for a fresh analysis and for a stored one.
function ReportView({ report, headingRef }) {
  const [pdfState,setPdfState] = useState('')
  async function exportPdf() {
    setPdfState("Exporting…")
    try { await downloadPdf(report); setPdfState("") } catch(e) { setPdfState(e.message) }
  }
  function exportReport() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(report,null,2)], {type:'application/json'}))
    const a=document.createElement('a'); a.href=url; a.download=`athena-report-${report.sha256?.slice(0,12)||'scan'}.json`; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000)
  }
  return (
    <article className="report" aria-labelledby="report-title">
      <div className="report-toolbar"><h3>Investigation report</h3><div><button className="btn" disabled={pdfState==='Exporting…'} onClick={exportPdf}>Export PDF</button> <button className="btn" onClick={exportReport}>Export JSON (sensitive)</button></div></div><VerdictCard report={report} headingRef={headingRef} />
      {pdfState&&<p role="status">{pdfState}</p>}
      <RiskDetails report={report} />
      <div className="report__grid">
        <div className="report__main">
          <Summary verdict={report.verdict} />
          <FindingsList items={report.findings} />
        </div>
        <div className="report__side">
          <MessageDetails extracted={report.extracted} />
          <KnowledgeList items={report.intel} cited={report.verdict.sources} />
          <RunInfo report={report} />
        </div>
      </div>
    </article>
  )
}

export default ReportView
