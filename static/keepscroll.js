/* PharmaFind: keep the scroll position after a form is submitted.
   Every button that posts a form (favorite, review, report, confirm stock, save, delete...)
   reloads the page, and the browser then starts at the top. This remembers where the
   person was just before the submit and puts them back there on the page that loads next.
   It only does this right after a form submit, never when they click an ordinary link. */
(function () {
    "use strict";

    var KEY = "pf-scroll-keep";
    var MAX_AGE_MS = 15000;

    function here() { return location.pathname + location.search; }

    // 1. Before a form is posted, remember the page and how far down it was scrolled.
    document.addEventListener("submit", function (e) {
        var form = e.target;
        if (e.defaultPrevented || !form || !form.method || form.method.toLowerCase() !== "post") return;
        try {
            sessionStorage.setItem(KEY, JSON.stringify({ url: here(), y: window.pageYOffset, t: Date.now() }));
        } catch (err) { /* storage blocked: the page just starts at the top, as before */ }
    });

    // 2. On the next page load, scroll back if it is the same page and the save is fresh.
    var saved = null;
    try {
        saved = JSON.parse(sessionStorage.getItem(KEY) || "null");
        sessionStorage.removeItem(KEY);
    } catch (err) { saved = null; }

    if (!saved || saved.url !== here() || Date.now() - saved.t > MAX_AGE_MS || !(saved.y > 0)) return;

    function restore() { window.scrollTo(0, saved.y); }
    restore();
    // Images and the map can change the page height as they load, so check once more.
    window.addEventListener("load", function () {
        if (Math.abs(window.pageYOffset - saved.y) > 4) restore();
    });

    // 3. The flash message ("Review posted", etc.) sits at the top of the page, so after
    //    scrolling back it would be out of sight. Float it on screen for a few seconds.
    //    (Staff pages already show their messages as floating toasts.)
    var flash = document.querySelector(".pf-flash-stack, .pfa-flash-stack");
    if (flash && saved.y > 120) {
        var style = document.createElement("style");
        style.textContent =
            ".pf-keep-toast{position:fixed!important;top:80px;left:50%;transform:translateX(-50%);" +
            "z-index:1000;width:min(560px,calc(100vw - 32px));margin:0!important;padding:0!important;" +
            "cursor:pointer;transition:opacity .4s}" +
            ".pf-keep-toast>*{box-shadow:0 6px 20px rgba(20,48,77,.18)}" +
            ".pf-keep-toast.is-hiding{opacity:0}";
        document.head.appendChild(style);
        flash.classList.add("pf-keep-toast");
        var hide = function () {
            flash.classList.add("is-hiding");
            setTimeout(function () { flash.style.display = "none"; }, 400);
        };
        flash.addEventListener("click", hide);
        setTimeout(hide, 6000);
    }
})();