import { Suspense } from "react";

import { RepositoryList } from "./repository-list";

export const metadata = { title: "Repositories" };

export default function RepositoriesPage() {
  return (
    <Suspense>
      <RepositoryList />
    </Suspense>
  );
}
