import Layout from "@/components/Layout";
import { ArrowLeft } from "lucide-react";
import { useNavigate } from "react-router-dom";

interface PagePlaceholderProps {
  title: string;
  description: string;
  icon?: React.ReactNode;
}

export default function PagePlaceholder({
  title,
  description,
  icon,
}: PagePlaceholderProps) {
  const navigate = useNavigate();

  return (
    <Layout>
      <div className="flex flex-col items-center justify-center min-h-[60vh]">
        <div className="text-center max-w-md">
          {icon && (
            <div className="flex justify-center mb-6 text-primary">
              {icon}
            </div>
          )}
          <h1 className="text-3xl font-bold text-foreground mb-4">{title}</h1>
          <p className="text-muted-foreground mb-8">{description}</p>
          <p className="text-sm text-muted-foreground mb-8">
            This page is a placeholder. You can customize this content by continuing to prompt the AI to fill in the details you'd like to see here.
          </p>
          <button
            onClick={() => navigate("/")}
            className="inline-flex items-center gap-2 px-6 py-2 bg-primary text-primary-foreground rounded-lg hover:bg-primary/90 transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            Back to Dashboard
          </button>
        </div>
      </div>
    </Layout>
  );
}
