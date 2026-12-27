import React from "react";
// Fonts come with the app, so it looks the same in a VM without internet.
import "@fontsource/inter/latin-400.css";
import "@fontsource/inter/latin-600.css";
import "@fontsource/orbitron/latin-600.css";
import "@fontsource/orbitron/latin-700.css";
import "@fontsource/rajdhani/latin-500.css";
import "@fontsource/rajdhani/latin-700.css";
import "./global.css";

import { createRoot } from "react-dom/client";
import { HashRouter, Routes, Route } from "react-router-dom";
import { ScanProvider } from "./lib/ScanContext";
import Layout from "./pages/Layout";
import Splash from "./pages/Splash";
import Dashboard from "./pages/Dashboard";
import Monitoring from "./pages/Monitoring";
import DumpsCollected from "./pages/DumpsCollected";
import NotFound from "./pages/NotFound";
import ForensicsAgent from "./pages/ForensicsAgent";
import VerdictAgent from "./pages/VerdictAgent";

const App = () => (
  <ScanProvider>
    <HashRouter>
      <Routes>
        <Route path="/" element={<Splash />} />
        <Route path="/dashboard" element={<Layout><Dashboard /></Layout>} />
        <Route path="/scan" element={<Layout><Monitoring /></Layout>} />
        <Route path="/dump" element={<Layout><DumpsCollected /></Layout>} />
        <Route path="/forensics" element={<Layout><ForensicsAgent /></Layout>} />
        <Route path="/verdict" element={<Layout><VerdictAgent /></Layout>} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </HashRouter>
  </ScanProvider>
);

const rootElement = document.getElementById("root");
if (rootElement) {
  createRoot(rootElement).render(<App />);
  // Reveal UI after React mount — prevents FOUC / blur artifact
  requestAnimationFrame(() => {
    rootElement.classList.add('hydrated');
  });
}
