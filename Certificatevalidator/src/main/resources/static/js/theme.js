
(function () {

    const THEME_KEY = "trustme-theme";

    function getSavedTheme() {
        try {
            const savedTheme = localStorage.getItem(THEME_KEY);

            return savedTheme === "dark" ? "dark" : "light";
        } catch (error) {
            return "light";
        }
    }

    function applyTheme(theme) {

        document.documentElement.setAttribute("data-theme", theme);

        const themeIcon = document.getElementById("themeIcon");
        const themeText = document.getElementById("themeText");

        if (themeIcon) {
            themeIcon.textContent = theme === "dark" ? "☀️" : "🌙";
        }

        if (themeText) {
            themeText.textContent = theme === "dark"
                ? "Light Mode"
                : "Dark Mode";
        }
    }

    function saveTheme(theme) {
        try {
            localStorage.setItem(THEME_KEY, theme);
        } catch (error) {
            console.warn("Unable to save theme preference.");
        }
    }

    // Apply saved theme as soon as this script runs.
    applyTheme(getSavedTheme());

    document.addEventListener("DOMContentLoaded", function () {

        const themeToggle = document.getElementById("themeToggle");

        if (!themeToggle) {
            return;
        }

        themeToggle.addEventListener("click", function () {

            const currentTheme =
                document.documentElement.getAttribute("data-theme");

            const newTheme =
                currentTheme === "dark" ? "light" : "dark";

            applyTheme(newTheme);
            saveTheme(newTheme);

        });

    });

})();
