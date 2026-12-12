import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

const host = document.getElementById("root");
if (!host) throw new Error("#root missing from index.html");

function render() {
  createRoot(host!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

// Preview builds only. Vite evaluates the flag at build time and drops the
// whole branch from a normal build, so no sample data and no fetch shim
// ships to the live dashboard. No top-level await: the build targets
// browsers that do not support it.
if (import.meta.env.VITE_MOCK) {
  import("./mock").then(({ installMocks }) => {
    installMocks();
    render();
  });
} else {
  render();
}
