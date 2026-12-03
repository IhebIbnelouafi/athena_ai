function Topbar({ title, subtitle, online }) {
  return (
    <header className="topbar">
      <div>
        <h2 className="topbar__title">{title}</h2>
        <p className="topbar__subtitle">{subtitle}</p>
      </div>

      <div className="topbar__right">
        <span role="status" className={`status ${online ? 'status--on' : ''}`}>
          <i className="status__dot" />
          {online === null ? 'Checking API' : online ? 'API online' : 'API offline'}
        </span>
        
      </div>
    </header>
  )
}

export default Topbar