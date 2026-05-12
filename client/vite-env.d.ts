/// <reference types="vite/client" />

interface PywebviewApi {
	minimize: () => Promise<boolean>;
	toggle_maximize: () => Promise<boolean>;
	close: () => Promise<boolean>;
	desktop: () => Promise<boolean>;
}

interface Window {
	pywebview?: {
		api: PywebviewApi;
	};
}
