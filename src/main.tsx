import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './style.css'
import './scheduling.css'
import './adguard-export.css'
import './devices.css'
import './policies.css'
createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>)
