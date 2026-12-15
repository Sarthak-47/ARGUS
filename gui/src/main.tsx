import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
// Fonts are bundled with the app. They used to load from Google Fonts, which
// the app's own CSP (connect/style/font from 'self' only) blocked, so
// installed builds fell back to Georgia/Consolas. Variable Bodoni Moda also
// carries the optical-size axis, which keeps its hairlines intact at small sizes.
import "@fontsource-variable/bodoni-moda/opsz.css";
import "@fontsource-variable/bodoni-moda/opsz-italic.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "./styles.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
