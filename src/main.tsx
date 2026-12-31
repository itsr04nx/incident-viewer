import { createRoot } from 'react-dom/client';
import App from './App';

// No StrictMode: legacy init registers window handlers/listeners once.
createRoot(document.getElementById('root')!).render(<App />);
