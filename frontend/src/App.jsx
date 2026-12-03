import { useState } from 'react'
import './App.css'
import Landing from './pages/Landing'
import Dashboard from './pages/Dashboard'

function App() {
  // state: which screen is showing. Starts on the landing page.
  const [view, setView] = useState('landing')

  // Show the dashboard when state says so
  if (view === 'dashboard') {
    return <Dashboard onExit={() => setView('landing')} />
  }

  // Otherwise show the landing page
  return <Landing onEnter={() => setView('dashboard')} />
}

export default App