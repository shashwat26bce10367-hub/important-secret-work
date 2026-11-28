import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import './index.css';
import { dismissBootScreen, updateBootScreen } from './utils/bootScreen.ts';
import { frontendPerfMonitor } from './utils/frontendPerfMonitor.ts';

frontendPerfMonitor.init();
updateBootScreen('Initializing security workspace...', 0.55);

// Guarantee the startup window never blocks the UI if network probes stall
window.setTimeout(dismissBootScreen, 4500);

createRoot(document.getElementById('root')!).render(
  <ErrorBoundary>
    <App />
  </ErrorBoundary>
);
