// sidebar.js — collapse/reveal behavior shared by every page.
// Click the shield mark to minimize the sidebar; click the small floating
// tab that appears to bring it back. Same behavior that used to live only
// inline in dashboard.html — now shared so it works on every page.
document.addEventListener('DOMContentLoaded', function () {
    const shell = document.getElementById('shell');
    const sidebar = document.getElementById('sidebar');
    const reveal = document.getElementById('sidebarReveal');
    const toggle = document.getElementById('sidebarToggle');

    if (!shell || !sidebar || !reveal || !toggle) return;

    toggle.addEventListener('click', function () {
        shell.classList.add('sidebar-collapsed');
        sidebar.classList.add('collapsed');
        reveal.classList.add('show');
    });
    reveal.addEventListener('click', function () {
        shell.classList.remove('sidebar-collapsed');
        sidebar.classList.remove('collapsed');
        reveal.classList.remove('show');
    });
});
