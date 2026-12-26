using FaydaHealth.Prescriptions.Models;
using Microsoft.EntityFrameworkCore;

namespace FaydaHealth.Prescriptions.Services;

/// <summary>
/// Demo data (no real patient data). Seeds one OPEN prescription (warfarin, FR-603/604
/// demo) for the pharmacist work list — only when the Pharmacy module itself is stubbed
/// (PeerStubs:Drugs=true), because the item references the deterministic stub drug ids.
/// With the real Pharmacy module running, prescriptions are created through the API and
/// nothing is seeded. Idempotent: the demo prescription is identified by its
/// deterministic visit id and is never inserted twice.
/// </summary>
public static class PrescriptionSeeder
{
    // Same deterministic ids as Services/PeerStubs.cs StubDrugApi.
    public static readonly Guid WarfarinStubId = Guid.Parse("33333333-3333-3333-3333-333333333333");

    public const string DemoPatientId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    public static readonly Guid DemoVisitId = Guid.Parse("cccccccc-cccc-cccc-cccc-cccccccccccc");

    public static async Task SeedAsync(PrescriptionDbContext db, bool stubDrugsEnabled)
    {
        if (!stubDrugsEnabled || await db.Prescriptions.AnyAsync(p => p.VisitId == DemoVisitId)) return;

        db.Prescriptions.Add(new Prescription
        {
            PatientId = Guid.Parse(DemoPatientId),
            DoctorId = Guid.Parse("00000000-0000-0000-0000-000000000002"),
            VisitId = DemoVisitId,
            FacilityId = Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
            PatientName = "Abebe Kebede",
            DoctorName = "Dr. Sara Tesfaye",
            Status = PrescriptionStatus.Open,          // FR-503 lifecycle starts here
            IssuedAtUtc = DateTime.UtcNow.AddDays(-3),
            ExpiresAtUtc = DateTime.UtcNow.AddDays(4),
            Notes = "Anticoagulation maintenance",
            Items =
            {
                new PrescriptionItem
                {
                    DrugId = WarfarinStubId,
                    DrugName = "Warfarin",             // FR-501 snapshot
                    Strength = "5 mg",
                    Form = "tablet",
                    AtcCode = "B01AA03",
                    Dose = "5 mg",
                    Frequency = "once daily",
                    DurationDays = 7,
                    Quantity = 7,
                    DispensedQuantity = 0,
                    Instructions = "Take at the same time each evening; monitor INR.",
                    MaxRefills = 0
                }
            }
        });

        await db.SaveChangesAsync();
    }

    public sealed record DemoItem(
        Guid DrugId, string DrugName, string Strength, string Form, string AtcCode,
        string Dose, string Frequency, int DurationDays, int Quantity, int MaxRefills,
        string? Instructions);

    /// <summary>
    /// Development-only demo prescription referencing real Pharmacy catalog drug ids and a
    /// real clinical patient, so the pharmacist work list and dispense flow have data when
    /// no stub drugs are configured. Skips when the patient already has a prescription.
    /// </summary>
    public static async Task SeedDemoAsync(
        PrescriptionDbContext db,
        Guid patientId, string patientName,
        Guid doctorId, string doctorName,
        Guid facilityId,
        IReadOnlyList<DemoItem> items)
    {
        if (items.Count == 0) return;
        if (await db.Prescriptions.AnyAsync(p => p.PatientId == patientId)) return;

        db.Prescriptions.Add(new Prescription
        {
            PatientId = patientId,
            PatientName = patientName,
            DoctorId = doctorId,
            DoctorName = doctorName,
            VisitId = Guid.NewGuid(),
            FacilityId = facilityId,
            Status = PrescriptionStatus.Open,
            IssuedAtUtc = DateTime.UtcNow.AddDays(-1),
            ExpiresAtUtc = DateTime.UtcNow.AddDays(6),
            Notes = "Pharmacy demo prescription",
            Items = items.Select(item => new PrescriptionItem
            {
                DrugId = item.DrugId,
                DrugName = item.DrugName,
                Strength = item.Strength,
                Form = item.Form,
                AtcCode = item.AtcCode,
                Dose = item.Dose,
                Frequency = item.Frequency,
                DurationDays = item.DurationDays,
                Quantity = item.Quantity,
                DispensedQuantity = 0,
                Instructions = item.Instructions,
                MaxRefills = item.MaxRefills
            }).ToList()
        });

        await db.SaveChangesAsync();
    }
}
