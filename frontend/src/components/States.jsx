import { AlertTriangle, RefreshCw } from 'lucide-react'

export function Spinner({ size = 16, label = 'Loading' }) {
  return <span className="spinner" role="status" aria-label={label} style={{ width: size, height: size }} />
}

// Placeholder lines shown while content is loading. Decorative: screen readers skip it.
export function Skeleton({ lines = 3, tall = false }) {
  return (
    <div className="skeleton" aria-hidden="true">
      {Array.from({ length: lines }, (_, i) => (
        <span
          key={i}
          className={`skeleton__line${tall && i === 0 ? ' skeleton__line--tall' : ''}`}
          style={{ width: `${100 - ((i * 13) % 40)}%` }}
        />
      ))}
    </div>
  )
}

export function EmptyState({ icon: Icon, title, children, action }) {
  return (
    <div className="empty">
      {Icon && <Icon size={28} className="empty__icon" aria-hidden="true" />}
      <p className="empty__title">{title}</p>
      {children && <p className="empty__text">{children}</p>}
      {action && <div className="empty__action">{action}</div>}
    </div>
  )
}

export function ErrorBanner({ title = 'Something went wrong', message, onRetry }) {
  return (
    <div className="alert alert--error" role="alert">
      <AlertTriangle size={18} aria-hidden="true" />
      <div className="alert__body">
        <p className="alert__title">{title}</p>
        {message && <p className="alert__text">{message}</p>}
      </div>
      {onRetry && (
        <button type="button" className="btn btn--sm" onClick={onRetry}>
          <RefreshCw size={14} aria-hidden="true" />
          Retry
        </button>
      )}
    </div>
  )
}
