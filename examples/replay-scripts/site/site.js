const search = document.getElementById("search");
const result = document.getElementById("result");

search.addEventListener("input", function () {
  const value = search.value.trim();
  result.textContent = value ? "Showing: " + value : "Showing: all items";
  for (const item of document.querySelectorAll("li")) {
    item.hidden = value !== "" && !item.textContent.toLowerCase().includes(value.toLowerCase());
  }
});

search.addEventListener("keydown", function (event) {
  if (event.key === "Enter") event.preventDefault();
});
