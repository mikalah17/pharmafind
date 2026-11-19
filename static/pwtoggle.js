/* PharmaFind: show/hide eye on every password box, plus example text (placeholders)
   on email, username, name and phone boxes. Loaded once from each base template.
   - Password boxes that already have their own eye button (pharmacy registration) are skipped.
   - A placeholder that is already written in the HTML is never overwritten. */
(function () {
    "use strict";

    var ICON_SHOW = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
    var ICON_HIDE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.9 17.9A10.6 10.6 0 0 1 12 19c-6.4 0-10-7-10-7a18.5 18.5 0 0 1 4.1-5.1"/><path d="M9.9 5.2A10 10 0 0 1 12 5c6.4 0 10 7 10 7a18.6 18.6 0 0 1-2.2 3.2"/><path d="M14.1 14.1a3 3 0 1 1-4.2-4.2"/><path d="M2 2l20 20"/></svg>';

    /* The svg rule below resets margin and colour on purpose: admin.css has
       ".pf-input svg { margin-left: 22px; color: #8da2b5 }" for the lock icon, and that
       rule also matches the eye icon, which pushed it to the right edge. */
    var css =
        ".pf-pw{position:relative;display:block;width:100%;height:100%;min-width:0;flex:1 1 auto}" +
        ".pf-pw>input.pf-pw-input{display:block;width:100%;min-width:0;padding-right:44px;box-sizing:border-box}" +
        ".pf-pw>button.pf-pw-btn{position:absolute;top:50%;right:6px;transform:translateY(-50%);" +
        "width:32px;height:32px;display:flex;align-items:center;justify-content:center;margin:0;" +
        "padding:0!important;border:0!important;border-radius:6px;background:transparent!important;" +
        "box-shadow:none!important;color:var(--pf-ink-2,#5b6b7a);cursor:pointer;line-height:0}" +
        ".pf-pw>button.pf-pw-btn:hover{color:var(--pf-blue,#0a72c8);background:rgba(10,114,200,.08)!important}" +
        ".pf-pw>button.pf-pw-btn:focus-visible{outline:2px solid var(--pf-blue,#0a72c8);outline-offset:1px}" +
        ".pf-pw>button.pf-pw-btn svg{width:20px;height:20px;display:block;flex:none;margin:0;color:inherit}";

    function injectStyle() {
        var el = document.createElement("style");
        el.textContent = css;
        document.head.appendChild(el);
    }

    function passwordPlaceholder(input) {
        var name = (input.getAttribute("name") || "").toLowerCase();
        var id = (input.id || "").toLowerCase();
        var auto = (input.getAttribute("autocomplete") || "").toLowerCase();
        if (name === "current") return "Current password";
        if (name === "confirm" || name === "password_confirm" || id === "pw2") return "Re-enter your password";
        if (name === "new" || auto === "new-password") return "At least 8 characters";
        return "Enter your password";
    }

    function examplePlaceholder(input) {
        var type = (input.getAttribute("type") || "text").toLowerCase();
        var name = (input.getAttribute("name") || "").toLowerCase();
        if (type === "password") return passwordPlaceholder(input);
        if (type === "email") return "email@example.com";
        if (type === "tel") return "0917-000-0000";
        if (name === "username") return "Your username";
        if (name === "full_name" || name === "name") return "Juan Dela Cruz";
        return "";
    }

    function addPlaceholder(input) {
        if (input.hasAttribute("placeholder") || input.readOnly || input.disabled) return;
        var text = examplePlaceholder(input);
        if (text) input.setAttribute("placeholder", text);
    }

    function hasOwnEye(input) {
        var box = input.closest("label, .sa-field, .pr-field");
        return !!(box && box.querySelector("[data-eye]"));
    }

    function addToggle(input) {
        if (input.classList.contains("pf-pw-input") || hasOwnEye(input)) return;

        var hadFocus = document.activeElement === input;
        var wrap = document.createElement("span");
        wrap.className = "pf-pw";
        input.parentNode.insertBefore(wrap, input);
        wrap.appendChild(input);
        input.classList.add("pf-pw-input");

        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "pf-pw-btn";
        btn.setAttribute("aria-label", "Show password");
        btn.setAttribute("aria-pressed", "false");
        btn.innerHTML = ICON_SHOW;
        wrap.appendChild(btn);

        btn.addEventListener("click", function () {
            var start = input.selectionStart, end = input.selectionEnd;
            var showing = input.type === "password";
            input.type = showing ? "text" : "password";
            btn.innerHTML = showing ? ICON_HIDE : ICON_SHOW;
            btn.setAttribute("aria-label", showing ? "Hide password" : "Show password");
            btn.setAttribute("aria-pressed", showing ? "true" : "false");
            input.focus();
            try { input.setSelectionRange(start, end); } catch (e) { /* not supported, ignore */ }
        });

        if (hadFocus) input.focus();   // moving the box into the wrapper can drop autofocus
    }

    function init() {
        injectStyle();
        var inputs = document.querySelectorAll("input");
        for (var i = 0; i < inputs.length; i++) {
            var input = inputs[i];
            addPlaceholder(input);
            if ((input.getAttribute("type") || "").toLowerCase() === "password") addToggle(input);
        }
    }

    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
    else init();
})();