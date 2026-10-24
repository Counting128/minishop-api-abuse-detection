// Chế độ sáng/tối. Lựa chọn của người dùng lưu ở localStorage (chỉ là tùy chọn giao diện, không phải
// dữ liệu nhạy cảm; token thì KHÔNG BAO GIỜ vào localStorage, xem api/client.ts). Chưa chọn thì theo
// hệ điều hành, và đổi theo nếu hệ điều hành đổi.
import { useEffect, useState } from "react";

export type Theme = "light" | "dark";

const STORAGE_KEY = "minishop-theme";
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

// localStorage có thể ném lỗi (chặn cookie, chế độ riêng tư): coi như chưa chọn.
function storedTheme(): Theme | null {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === "light" || value === "dark" ? value : null;
  } catch {
    return null;
  }
}

function resolveTheme(): Theme {
  return storedTheme() ?? (systemDark.matches ? "dark" : "light");
}

function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
}

/** Gọi một lần trước khi render để trang không chớp sai màu lúc tải. */
export function initTheme(): void {
  applyTheme(resolveTheme());
}

export function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(resolveTheme);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    // Chỉ đi theo hệ điều hành khi người dùng chưa tự chọn.
    const onChange = () => {
      if (!storedTheme()) setTheme(systemDark.matches ? "dark" : "light");
    };
    systemDark.addEventListener("change", onChange);
    return () => systemDark.removeEventListener("change", onChange);
  }, []);

  function toggle() {
    const next: Theme = theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Không lưu được thì vẫn đổi trong phiên hiện tại.
    }
    setTheme(next);
  }

  const label = theme === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối";
  return (
    <button className="theme-toggle" onClick={toggle} aria-label={label} title={label}>
      {theme === "dark" ? "☀" : "☾"}
    </button>
  );
}
