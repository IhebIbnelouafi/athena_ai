import { StrictMode } from 'react'            // helper that warns about mistakes in development
import { createRoot } from 'react-dom/client' // connects React to the browser page
import './index.css'                           // load global styles
import App from './App.jsx'                    // our main component

// Find <div id="root"> and render our app inside it
createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>
)