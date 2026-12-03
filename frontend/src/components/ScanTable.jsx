import { KINDS, formatDateTime } from '../ui'
import { VerdictBadge } from './Badge'
import ScoreMeter from './ScoreMeter'

// A list of stored investigations. A click anywhere on a row opens it; the input name is a real
// button inside the row, so the whole table also works with the keyboard.
function ScanTable({ rows, onOpen, selectedId, compact = false }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Input</th>
            <th scope="col">Verdict</th>
            <th scope="col">Risk</th>
            {!compact && <th scope="col">Engine</th>}
            {!compact && <th scope="col">Seen</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} className={r.id === selectedId ? 'is-selected' : undefined} onClick={() => onOpen?.(r.id)}>
              <td className="table__time" title={r.created_at}>
                {formatDateTime(r.created_at)}
              </td>
              <td className="table__input">
                <button type="button" className="link-btn" aria-current={r.id === selectedId ? 'true' : undefined}>
                  {r.filename || 'Pasted text'}
                </button>
                <span className="table__sub">{KINDS[r.kind] || r.kind}</span>
              </td>
              <td>
                <VerdictBadge label={r.label} />
              </td>
              <td style={{ minWidth: 150 }}>
                <ScoreMeter score={r.risk_score} label={r.label} size="sm" />
              </td>
              {!compact && <td className="mono">{r.model || '-'}</td>}
              {!compact && <td>{r.hits + 1}×</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export default ScanTable
