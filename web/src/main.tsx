import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./tailwind.css";
import "./styles.css";
import "./argus-theme.css";
import "./argus-light.css";
import "./argus-situation.css";
import "./shadcn-shell.css";
import "./theme-skins.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>
);
