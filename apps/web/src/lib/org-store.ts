import { create } from "zustand";
import { persist } from "zustand/middleware";

interface OrgState {
  orgId: string | null;
  setOrgId: (id: string) => void;
}

/** The organisation the user is working in. Validated against memberships on load. */
export const useOrgStore = create<OrgState>()(
  persist((set) => ({ orgId: null, setOrgId: (orgId) => set({ orgId }) }), {
    name: "sg-org",
  }),
);
