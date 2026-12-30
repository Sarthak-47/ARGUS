import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
// The fonts ship with the app: its CSP allows nothing from outside.
import "@fontsource-variable/anybody/wdth.css";
import "@fontsource-variable/host-grotesk/wght.css";
import "@fontsource/azeret-mono/400.css";
import "@fontsource/azeret-mono/500.css";
import "./styles.css";
import { applyTheme } from "./theme";

applyTheme();
ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
