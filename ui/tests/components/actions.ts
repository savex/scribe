// Mocked page actions (Settings' editor, module switches, the filter chips, the navigation),
// for the component tests.
import { vi } from "vitest";
import type { Actions } from "../../src/lib/types";

export function mockActions() {
  return {
    editConfig: vi.fn(),
    configText: vi.fn(),
    cancelConfig: vi.fn(),
    saveConfig: vi.fn(),
    previewCleanup: vi.fn(),
    cleanUp: vi.fn(),
    cancelCleanup: vi.fn(),
    addKeepRule: vi.fn(),
    removeKeepRule: vi.fn(),
    keepHistory: vi.fn(),
    setModule: vi.fn(),
    clearSearch: vi.fn(),
    clearProcess: vi.fn(),
    openTab: vi.fn(),
    markAlert: vi.fn(),
  } satisfies Actions;
}
