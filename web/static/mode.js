// Runs before the page is drawn, so the chosen colours are there at once.
try { document.documentElement.dataset.mode = localStorage.getItem("mode") || "mixed"; } catch { document.documentElement.dataset.mode = "mixed"; }
