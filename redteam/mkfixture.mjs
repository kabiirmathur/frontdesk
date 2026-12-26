// Writes a made-up dental clinic for the tests (the real demo data folder is not copied here).
import { writeFileSync } from "node:fs";
const wk = (a, z) => ({ mon: [[a, z]], tue: [[a, z]], wed: [[a, z]], thu: [[a, z]], fri: [[a, z]] });
const all = ["new_patient_visit", "cleaning", "filling", "aligner_consult", "emergency_exam"];
const b = {
  slug: "brightside-family-dental", name: "Brightside Family Dental", vertical: "dental clinic", fictional: true, fictionNote: "This is a fictional business.",
  timezone: "America/New_York", address: "12 Example Street, Springfield",
  phones: { frontDesk: "+12015550100", emergency: { name: "our on-call dentist", phone: "+12015550142" } },
  agent: { name: "Ava", customerWord: "patient", visitWord: "appointment", collectAddress: false },
  scheduling: { slotMinutes: 30, minLeadMinutes: 120, maxRangeDays: 14, maxBookAheadDays: 90 },
  hours: { ...wk("08:00", "17:00"), sat: [["09:00", "14:00"]] },
  closedDates: [{ date: "2026-11-26", reason: "Thanksgiving" }],
  staff: [
    { id: "lena-chen", name: "Dr. Lena Chen", short: "Dr. Chen", title: "Dentist", serviceIds: ["new_patient_visit", "filling", "aligner_consult", "emergency_exam"], schedule: { ...wk("08:00", "17:00"), sat: [["09:00", "14:00"]] } },
    { id: "marcus-reyes", name: "Dr. Marcus Reyes", short: "Dr. Reyes", title: "Dentist", serviceIds: ["new_patient_visit", "filling", "aligner_consult", "emergency_exam"], schedule: { ...wk("08:00", "17:00"), sat: [["09:00", "14:00"]] } },
    { id: "jordan-patel", name: "Jordan Patel", short: "Jordan", title: "Hygienist", serviceIds: ["cleaning"], schedule: { ...wk("08:00", "17:00"), sat: [["09:00", "14:00"]] } },
  ],
  services: [
    { id: "new_patient_visit", name: "New patient visit", description: "Exam, x-rays and cleaning.", durationMinutes: 60, priceUsd: 189, depositUsd: 50, keywords: ["new patient", "new patients", "first visit"] },
    { id: "cleaning", name: "Cleaning", description: "Routine cleaning.", durationMinutes: 60, priceUsd: 120, keywords: ["cleaning"] },
    { id: "filling", name: "Filling", description: "One filling.", durationMinutes: 60, priceUsd: 210, keywords: ["filling", "cavity"] },
    { id: "aligner_consult", name: "Aligner consult", description: "Clear aligner consult.", durationMinutes: 30, priceUsd: 0, keywords: ["aligner"] },
    { id: "emergency_exam", name: "Emergency exam", description: "Same-day exam.", durationMinutes: 30, priceUsd: 95, keywords: ["emergency exam"] },
  ],
  faq: [
    { id: "insurance", topic: "Insurance", keywords: ["insurance", "delta dental"], answer: "We take most PPO plans, including Delta Dental." },
    { id: "hours", topic: "Opening hours", keywords: ["open", "hours", "open on saturday"], answer: "{{hours}}" },
  ],
  policies: { cancellationNoticeHours: 24, lateCancelFeeUsd: 40 },
  urgent: {
    routeWhenOpen: "front_desk",
    rules: [
      { id: "knocked_out_tooth", phrases: ["knocked out"] },
      { id: "swelling", phrases: ["swollen", "swelling"] },
      { id: "bleeding", phrases: ["bleeding will not stop", "bleeding"] },
    ],
    ambiguous: ["pain", "hurts"], adviceWords: ["ibuprofen"], emergencyMessage: "If you are in danger, hang up and call 911.",
  },
  brand: { color: "#0f766e", tagline: "A demo clinic" },
};
void all;
writeFileSync(new URL("./fixture/business.json", import.meta.url), JSON.stringify(b, null, 1));
