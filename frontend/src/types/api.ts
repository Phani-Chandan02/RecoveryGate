import { z } from "zod";

export const HealthResponseSchema = z.object({
  status: z.string(),
  service: z.string().optional(),
});

export type HealthResponse = z.infer<typeof HealthResponseSchema>;

export type DecisionType = "ACCEPT" | "REJECT" | "MANUAL_REVIEW";
export type CheckOutcome = "PASS" | "FAIL" | "UNKNOWN" | "ERROR";
