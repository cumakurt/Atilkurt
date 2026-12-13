"""Self-contained directory governance workspace, linked to the review form."""

from pathlib import Path

from reporting.html_safety import json_for_html_script

ASSETS = Path(__file__).resolve().parents[1]


def governance_section(workspace, language):
    data = workspace.get("governance")
    if not data:
        return ""
    css = (ASSETS / "governance.css").read_text(encoding="utf-8")
    script = (ASSETS / "governance.js").read_text(encoding="utf-8")
    tr = language == "tr"
    labels = [
        ("overview", "Organizasyon", "Organization"),
        ("evidence", "Bulgu kanıtları", "Finding evidence"),
        ("controls", "LDAP ve AD kanıtları", "LDAP and AD evidence"),
        ("quality", "Veri kalitesi", "Data quality"),
        ("lifecycle", "Hesap yaşam döngüsü", "Account lifecycle"),
        ("gpo", "GPO tutarlılığı", "GPO consistency"),
        ("feedback", "İnceleme eğilimleri", "Review patterns"),
        ("domains", "Etki alanları", "Domains"),
        ("plugins", "Kurallar ve eklentiler", "Rules and plugins"),
    ]
    pages = "".join(
        f'<button type="button" data-page="{key}">{turkish if tr else english}</button>'
        for key, turkish, english in labels
    )
    return f"""
    <style>{css}</style>
    <section class="tab-pane fade" id="governance" role="tabpanel" aria-labelledby="governance-tab">
      <div class="gov-header">
        <h3>{"Dizin denetimi" if tr else "Directory governance"}</h3>
        <button type="button" id="gov-present">{"Sunum modu" if tr else "Present"}</button>
      </div>
      <div id="gov-metrics"></div>
      <form id="gov-assistant">
        <label for="gov-query">{"Çevrimdışı rapor asistanı" if tr else "Offline report assistant"}</label>
        <div class="gov-header">
          <input type="search" id="gov-query" maxlength="250"
            placeholder="{"Örnek: Kaç kritik bulgu var?" if tr else "How many critical findings are there?"}">
          <button type="submit">{"Sor" if tr else "Ask"}</button>
        </div>
        <div id="gov-examples"></div>
        <output id="gov-answer" aria-live="polite"></output>
      </form>
      <nav id="gov-nav" aria-label="{"Denetim görünümleri" if tr else "Governance views"}">{pages}</nav>
      <div id="gov-view"></div>
    </section>
    <script type="application/json" id="governance-data">{json_for_html_script(data)}</script>
    <script>{script}</script>
    """
