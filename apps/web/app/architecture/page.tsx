import { ArchitectureExperience } from "@/components/ArchitectureExperience";

export const metadata = {
  title: "Protocol Architecture",
  description:
    "Technical specification of Audren: SmallWood+GKR post-quantum spend proofs, Depth-31 commitment tree, Depth-30 IMT, RFC 8554 LMS_H10 Spending Cards, and all 22 instructions.",
};

export default function ArchitecturePage() {
  return <ArchitectureExperience />;
}
