/* PacketPilot homepage: highlight the navigation entry of the section in view.
   The page works without this script. */
(function () {
  "use strict";
  var links = document.querySelectorAll(".nav a[href^='#']");
  if (!("IntersectionObserver" in window) || !links.length) return;
  var byId = {};
  var sections = [];
  for (var i = 0; i < links.length; i++) {
    var el = document.getElementById(links[i].getAttribute("href").slice(1));
    if (el) { byId[el.id] = links[i]; sections.push(el); }
  }
  var visible = {};
  function update() {
    var current = null;
    for (var k = 0; k < sections.length; k++) {
      if (visible[sections[k].id]) { current = sections[k].id; break; }
    }
    for (var key in byId) {
      if (Object.prototype.hasOwnProperty.call(byId, key)) {
        var on = key === current;
        byId[key].classList.toggle("active", on);
        if (on) byId[key].setAttribute("aria-current", "true"); else byId[key].removeAttribute("aria-current");
      }
    }
  }
  var observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) { visible[entry.target.id] = entry.isIntersecting; });
    update();
  }, { rootMargin: "-35% 0px -55% 0px" });
  sections.forEach(function (s) { observer.observe(s); });
})();
