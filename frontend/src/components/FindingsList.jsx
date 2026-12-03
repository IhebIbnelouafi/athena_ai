import { SeverityBadge } from './Badge'
function FindingsList({ items }) {
  if (!items || items.length === 0) return null // nothing to show

  return (
    <div className="extracted">
      <p className="extracted__title">Automated checks</p>
      <ul className="findings">
        {items.map((f, i) => (
          <li key={i} className={`finding finding--${f.severity}`}>
            <span className="finding__tool">{f.tool}</span>
            <SeverityBadge severity={f.severity} /><span>{f.detail}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

export default FindingsList