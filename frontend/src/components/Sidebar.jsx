
import {
  Shield,
  LayoutDashboard,
  ScanSearch,
  History,
  ShieldAlert,
  BarChart3,
  Settings,
  LogOut
} from 'lucide-react'

const items = [
  ['overview', 'Overview', LayoutDashboard],
  ['analyze', 'AI Analyst', ScanSearch],
  ['history', 'Investigations', History],
  ['threats', 'Threat Intelligence', ShieldAlert],
  
  ['settings', 'Settings', Settings]
]

export default function Sidebar({
  onExit,
  active,
  onNavigate
}) {
  return (
    <aside className="sidebar">

      <div className="sidebar__brand">
        <Shield size={28} />

        <div>
          ATHENA <small>AI</small>
          <span className="brand-caption">
            Dashboard
          </span>
        </div>
      </div>

      <p className="nav-caption">WORKSPACE</p>

      <nav
        className="sidebar__nav"
        aria-label="Workspace"
      >
        {items.map(([id, label, Icon]) => (
          <button
            key={id}
            className={`nav-item ${
              active === id ? 'nav-item--active' : ''
            }`}
            onClick={() => onNavigate(id)}
            aria-current={
              active === id ? 'page' : undefined
            }
          >
            <Icon size={18} strokeWidth={1.7} />
            {label}
          </button>
        ))}
      </nav>

      <button
        className="nav-item exit-nav"
        onClick={onExit}
      >
        <LogOut size={18} />
        Homepage
      </button>

    </aside>
  )
}
