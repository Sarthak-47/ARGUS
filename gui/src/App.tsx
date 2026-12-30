import { useEffect, type ReactNode } from "react";
import { Bar, StageFrame } from "./parts";
import { SCREENS, useStore, type Screen } from "./store";
import { Overview } from "./screens/Overview";
import { NewScan } from "./screens/NewScan";
import { Live } from "./screens/Live";
import { Findings } from "./screens/Findings";
import { Code } from "./screens/Code";
import { Settings } from "./screens/Settings";

const VIEW: Record<Screen, () => ReactNode> = { overview: Overview, scan: NewScan, live: Live, findings: Findings, code: Code, settings: Settings };

export default function App() {
  const screen = useStore((s) => s.screen), boot = useStore((s) => s.boot), View = VIEW[screen];
  useEffect(() => { void boot(); }, [boot]);

  // Each screen has its own address, so back and forward work.
  useEffect(() => {
    const apply = () => {
      const h = location.hash.replace(/^#\/?/, "") as Screen;
      if (SCREENS.includes(h) && h !== useStore.getState().screen) useStore.getState().go(h);
    };
    apply();
    addEventListener("hashchange", apply);
    return () => removeEventListener("hashchange", apply);
  }, []);

  return (
    <StageFrame>
      <Bar />
      <main key={screen} className={`scr ${screen}`}><View /></main>
    </StageFrame>
  );
}
