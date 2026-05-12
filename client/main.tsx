import React, { useState, useEffect } from "react";
import "./global.css";

import { Toaster } from "@/components/ui/toaster";
import { createRoot } from "react-dom/client";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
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

const queryClient = new QueryClient();

const App = () => {
  const [mounted, setMounted] = useState(false);
  
  useEffect(() => {
    setMounted(true);
  }, []);

  if (!mounted) return null;

  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <Toaster />
        <Sonner />
        <ScanProvider>
          <HashRouter>
            <Routes>
              {/* Splash / opening page (no layout) */}
              <Route path="/splash" element={<Splash />} />
              <Route path="/" element={<Splash />} />

              {/* Main app pages (with sidebar layout) */}
              <Route path="/dashboard" element={<Layout><Dashboard /></Layout>} />
              <Route path="/scan" element={<Layout><Monitoring /></Layout>} />
              <Route path="/dump" element={<Layout><DumpsCollected /></Layout>} />
              <Route path="/forensics" element={<Layout><ForensicsAgent /></Layout>} />
              <Route path="/verdict" element={<Layout><VerdictAgent /></Layout>} />

              {/* Legacy aliases */}
              <Route path="/dumps" element={<Layout><DumpsCollected /></Layout>} />

              <Route path="*" element={<NotFound />} />
            </Routes>
          </HashRouter>
        </ScanProvider>
      </TooltipProvider>
    </QueryClientProvider>
  );
};

const rootElement = document.getElementById("root");
if (rootElement) {
  createRoot(rootElement).render(<App />);
  // Reveal UI after React mount — prevents FOUC / blur artifact
  requestAnimationFrame(() => {
    rootElement.classList.add('hydrated');
  });
}
