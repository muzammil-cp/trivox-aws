// Controls shared by the panel and sign-in screen.
document.querySelectorAll('[data-password-toggle]').forEach(button => {
    const field = document.getElementById(button.getAttribute('aria-controls'));
    button.addEventListener('click', () => {
        const show = field.type === 'password';
        field.type = show ? 'text' : 'password';
        button.querySelector('i').className = show ? 'fa-solid fa-eye-slash' : 'fa-solid fa-eye';
        button.title = show ? 'Hide password' : 'Show password';
        button.setAttribute('aria-label', button.title);
    });
});

const menuButton = document.querySelector('.mobile-toggle');
if (menuButton) {
    const sidebar = document.getElementById('sidebar');
    const overlay = document.getElementById('mobile-overlay');
    const smallScreen = matchMedia('(max-width: 850px)');
    function setMenu(open) {
        sidebar.classList.toggle('active', open);
        sidebar.inert = smallScreen.matches && !open;
        menuButton.setAttribute('aria-expanded', String(open));
        overlay.hidden = !open;
        if (open) sidebar.querySelector('.nav-item').focus();
        else if (sidebar.inert) menuButton.focus({preventScroll: true});
    }
    sidebar.inert = smallScreen.matches;
    menuButton.addEventListener('click', () => setMenu(overlay.hidden));
    overlay.addEventListener('click', () => setMenu(false));
    sidebar.addEventListener('click', e => {
        if (e.target.closest('[data-tab]') && !overlay.hidden) setMenu(false);
    });
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape' && !overlay.hidden) setMenu(false);
    });
    smallScreen.addEventListener('change', () => setMenu(false));
}
