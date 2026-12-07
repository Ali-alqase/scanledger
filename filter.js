"use strict";
const search = document.getElementById("search");
const state = document.getElementById("state");
const severity = document.getElementById("severity");
const rows = Array.from(document.querySelectorAll("tbody tr"));
function filterRows() {
  const term = search.value.toLowerCase();
  let count = 0;
  for (const row of rows) {
    const visible = (!state.value || row.dataset.state === state.value) &&
      (!severity.value || row.dataset.severity === severity.value) && row.textContent.toLowerCase().includes(term);
    row.hidden = !visible;
    if (visible) count += 1;
  }
  document.getElementById("count").textContent = count + " of " + rows.length + " findings shown";
}
for (const input of [search, state, severity]) input.addEventListener("input", filterRows);
filterRows();
