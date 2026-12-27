// Same-origin dashboard (UI v2.1). Static files live in ./ui and are bundled as text (wrangler "Text" rule).
// All server/agent data is rendered via textContent (never innerHTML). Spec: docs/ui-design-spec.md
import HTML from "./ui/index.html";
import CSS from "./ui/app.css";
import JS from "./ui/client.js.txt"; // plain browser JS; .txt so the bundler ships it verbatim
export const DASHBOARD_HTML: string = HTML;
export const DASHBOARD_CSS: string = CSS;
export const DASHBOARD_JS: string = JS;
