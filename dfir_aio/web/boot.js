"use strict";
async function bgPoll() {
  try {
    if (S.state?.case) { S.jobs = (await api("/api/jobs")).jobs; updateJobsBadge(); renderNav(); }
  } catch (e) { }
}
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $("#gq").focus(); $("#gq").select(); }
  if (e.key === "Escape" && !$("#modal").classList.contains("hidden")) closeModal();
});
(async () => {
  await refreshState();
  await refreshEvidence();
  route();
  lensBtn();
  setInterval(bgPoll, 4000);
})();
