// Visibility acknowledgements are sent only as each confidence field enters the
// viewport. The server derives event contents and deduplicates them per option.
document.addEventListener("DOMContentLoaded", () => {
    const panel = document.querySelector(".decision-support[data-display-url]");
    if (!panel || !("IntersectionObserver" in window)) return;
    const observer = new IntersectionObserver((entries) => {
        for (const entry of entries) {
            if (!entry.isIntersecting || document.visibilityState !== "visible") continue;
            observer.unobserve(entry.target);
            fetch(panel.dataset.displayUrl, {
                method: "POST", credentials: "same-origin", keepalive: true,
                headers: {"Content-Type": "application/json", "X-CSRF-Token": panel.dataset.csrf},
                body: JSON.stringify({option_id: Number(entry.target.dataset.displayedOption)}),
            }).catch(() => {}); // Telemetry failure does not interrupt a decision.
        }
    }, {threshold: 0.5});
    // The primary callout and comparison also display stored confidence. All
    // belong to this page's one session; the server deduplicates repeated views.
    document.querySelectorAll("[data-displayed-option]").forEach((element) => observer.observe(element));
});

document.addEventListener("submit", (event) => {
    const form = event.target.closest(".decision-form");
    if (!form) return;
    if (form.dataset.submitting === "true") { event.preventDefault(); return; }
    form.dataset.submitting = "true";
    form.querySelector("button[type=submit]").disabled = true;
});

window.addEventListener("pageshow", (event) => {
    if (event.persisted && document.querySelector('.decision-form[data-submitting="true"]')) window.location.reload();
});
