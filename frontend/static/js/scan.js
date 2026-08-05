// Disables the submit button and shows a spinner while a scan runs,
// since some profiles (full_port, vuln, aggressive) can take minutes.

document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('scanForm');
    const btn = document.getElementById('scanSubmitBtn');
    if (!form || !btn) return;

    form.addEventListener('submit', () => {
        btn.disabled = true;
        btn.innerHTML =
            '<span class="spinner-border spinner-border-sm me-1"></span> Scanning… this may take a few minutes';
    });
});
