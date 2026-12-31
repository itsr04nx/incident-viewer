import { useEffect } from 'react';
import headerHtml from './fragments/header.html?raw';
import mainHtml from './fragments/main.html?raw';
import modalsHtml from './fragments/modals.html?raw';
import { initIncidentViewer } from './legacy';

/**
 * Template shell: markup fragments are verbatim from the legacy
 * static/index.html so the rendered DOM/look is identical. Migrate
 * fragments to JSX components one view at a time behind content tests.
 */
export default function App() {
  useEffect(() => { initIncidentViewer(); }, []);
  return (
    <>
      <div dangerouslySetInnerHTML={{ __html: headerHtml }} />
      <div dangerouslySetInnerHTML={{ __html: mainHtml }} />
      <div dangerouslySetInnerHTML={{ __html: modalsHtml }} />
    </>
  );
}
