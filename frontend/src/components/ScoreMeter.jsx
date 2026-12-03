import { verdictMeta } from '../ui'

// The risk score as a bar. The two ticks mark where the labels change (31 and 70),
// so the number can be read against the verdict bands.
export default function ScoreMeter({ score, label, size = 'md' }) {
  const value = Math.max(0, Math.min(100, Number(score) || 0))
  const tone = verdictMeta(label).tone

  return (
    <div className={`meter meter--${size} meter--${tone}`} role="img" aria-label={`Risk score ${value} out of 100`}>
      <div className="meter__track">
        <div className="meter__fill" style={{ width: `${value}%` }} />
        <span className="meter__tick" style={{ left: '31%' }} />
        <span className="meter__tick" style={{ left: '70%' }} />
      </div>
      <span className="meter__value">
        {value}
        <small>/100</small>
      </span>
    </div>
  )
}
