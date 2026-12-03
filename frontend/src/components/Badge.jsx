import { severityMeta, verdictMeta } from '../ui'

// Every status in the product is shown as text plus an icon or a tone: never colour alone.
export function Badge({ tone = 'neutral', icon: Icon, size, children }) {
  return (
    <span className={`badge badge--${tone}${size === 'lg' ? ' badge--lg' : ''}`}>
      {Icon && <Icon size={size === 'lg' ? 14 : 12} aria-hidden="true" />}
      {children}
    </span>
  )
}

export function VerdictBadge({ label, size }) {
  const meta = verdictMeta(label)
  return (
    <Badge tone={meta.tone} icon={meta.Icon} size={size}>
      {meta.label}
    </Badge>
  )
}

export function SeverityBadge({ severity }) {
  const meta = severityMeta(severity)
  return <Badge tone={meta.tone}>{meta.label}</Badge>
}
