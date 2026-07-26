(() => {
  const root = document.documentElement;
  const landscape = document.querySelector(".landscape");
  const themeButton = document.querySelector(".theme-toggle");
  const sceneButton = document.querySelector(".scene-control button");
  const sceneName = document.querySelector(".scene-name");
  const logoButton = document.querySelector(".logo-button");
  const logo = document.querySelector(".logo");
  const scenes = ["desert", "forest", "city", "coast"];
  const savedScene = sessionStorage.getItem("surf-scene");
  const initialScene = scenes.includes(savedScene)
    ? savedScene
    : scenes[Math.floor(Math.random() * scenes.length)];

  landscape.dataset.scene = initialScene;
  sceneName.textContent = initialScene;
  sessionStorage.setItem("surf-scene", initialScene);

  const setTheme = (theme) => {
    const isLight = theme === "light";
    root.classList.toggle("light", isLight);
    root.classList.toggle("dark", !isLight);
    themeButton.setAttribute("aria-label", isLight ? "Use dark theme" : "Use light theme");
  };

  const savedTheme = localStorage.getItem("surf-theme");
  setTheme(savedTheme === "light" ? "light" : "dark");

  themeButton.addEventListener("click", () => {
    const theme = root.classList.contains("light") ? "dark" : "light";
    setTheme(theme);
    localStorage.setItem("surf-theme", theme);
  });

  sceneButton.addEventListener("click", () => {
    const current = landscape.dataset.scene;
    const choices = scenes.filter((scene) => scene !== current);
    const next = choices[Math.floor(Math.random() * choices.length)];
    landscape.classList.remove("scene-changing");
    void landscape.offsetWidth;
    landscape.classList.add("scene-changing");
    landscape.dataset.scene = next;
    sceneName.textContent = next;
    sessionStorage.setItem("surf-scene", next);
    window.setTimeout(() => landscape.classList.remove("scene-changing"), 550);
  });

  logoButton.addEventListener("click", () => {
    logo.classList.remove("is-spinning");
    requestAnimationFrame(() => logo.classList.add("is-spinning"));
  });

  logo.addEventListener("transitionend", () => {
    logo.classList.remove("is-spinning");
  });
})();
