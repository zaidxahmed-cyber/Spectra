import "./global.css";

import { Toaster } from "@/components/ui/toaster";
import { createRoot } from "react-dom/client";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import Dashboard from "./pages/Dashboard";
import Analysis from "./pages/Analysis";
import Monitoring from "./pages/Monitoring";
import Suspicious from "./pages/Suspicious";
import Memory from "./pages/Memory";
import Detection from "./pages/Detection";
import Settings from "./pages/Settings";
import Help from "./pages/Help";
import NotFound from "./pages/NotFound";

const queryClient = new QueryClient();

const App = () => (
  <QueryClientProvider client={queryClient}>
    <TooltipProvider>
      <Toaster />
      <Sonner />
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/analysis" element={<Analysis />} />
          <Route path="/analysis/*" element={<Analysis />} />
          <Route path="/monitoring" element={<Monitoring />} />
          <Route path="/monitoring/*" element={<Monitoring />} />
          <Route path="/suspicious" element={<Suspicious />} />
          <Route path="/suspicious/*" element={<Suspicious />} />
          <Route path="/memory" element={<Memory />} />
          <Route path="/memory/*" element={<Memory />} />
          <Route path="/detection" element={<Detection />} />
          <Route path="/detection/*" element={<Detection />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/help" element={<Help />} />
          {/* ADD ALL CUSTOM ROUTES ABOVE THE CATCH-ALL "*" ROUTE */}
          <Route path="*" element={<NotFound />} />
        </Routes>
      </BrowserRouter>
    </TooltipProvider>
  </QueryClientProvider>
);

createRoot(document.getElementById("root")!).render(<App />);
