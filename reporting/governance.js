/* Offline governance views. All imported text enters the DOM as text nodes. */
document.addEventListener('DOMContentLoaded', () => {
    'use strict';
    const byId = id => document.getElementById(id);
    const data = JSON.parse(byId('governance-data').textContent);
    const {center, labels} = JSON.parse(byId('assessment-workspace-data').textContent);
    const root = byId('governance'), view = byId('gov-view');
    const tr = document.documentElement.lang === 'tr';
    const t = (a, b) => tr ? a : b;
    const normalize = s => String(s ?? '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ı/g, 'i');
    const names = new Map(center.findings.map(f => [f.finding_id, f]));
    const current = data.domains[0];
    const meanings = {
        missing: 'Eksik', invalid: 'Geçersiz', inconsistent: 'Tutarsız', duplicate: 'Mükerrer',
        not_observed: 'Hesap gözlemlenmedi', ambiguous: 'Birden fazla hesap', expired_enabled: 'Süresi dolmuş etkin hesap',
        departed_enabled: 'Ayrılış sonrası etkin', active_disabled: 'Çalışan hesabı devre dışı',
        early_enabled: 'İşe giriş öncesi etkin', role_mismatch: 'İK ile uyuşmuyor',
        no_ou_link: 'OU bağlantısı gözlemlenmedi', disabled_gpo: 'Her iki bileşen devre dışı',
        conflict: 'Farklı değerler', redundant: 'Tekrarlanan ayar', not_applied: 'RSoP kaydında yok',
        rsop_mismatch: 'Uygulanan değer farklı', predicted: 'Öngörülen', conditional: 'Koşullu',
        users: 'Kullanıcılar', computers: 'Bilgisayarlar', groups: 'Gruplar', gpos: 'GPO',
        not_supplied: 'İK verisi sağlanmadı', saved: 'Önceki değerlendirmeden', compared: 'Karşılaştırıldı',
        time_gap: 'Zaman bilgisi eksik veya kayıt tarihleri uyumsuz', critical: 'Kritik', high: 'Yüksek',
        medium: 'Orta', low: 'Düşük', supported: 'Kanıtlı', resolved: 'Çözüldü', unassessed: 'Değerlendirilmedi',
        accepted: 'Kabul edildi', '[unknown]': 'Bilinmeyen OU', '[root]': 'Kök', domain: 'Etki alanı'
    };
    function label(key) {
        if (!key) return '—';
        if (Object.prototype.hasOwnProperty.call(meanings, key)) return tr ? meanings[key] : String(key).replaceAll('_', ' ');
        if (Object.prototype.hasOwnProperty.call(labels, key)) return labels[key];
        return String(key).replaceAll('_', ' ');
    }
    function add(parent, tag, text, cls) {
        const el = document.createElement(tag);
        if (text !== undefined) el.textContent = text ?? '—';
        if (cls) el.className = cls;
        parent.appendChild(el);
        return el;
    }
    function button(parent, text, action) {
        const b = add(parent, 'button', text);
        b.type = 'button';
        b.addEventListener('click', action);
        return b;
    }
    function article(title, note) {
        const section = add(view, 'article');
        add(section, 'h4', title);
        if (note) add(section, 'p', note);
        return section;
    }
    function metric(parent, name, number) {
        add(add(parent, 'div', name), 'strong', String(number ?? '—'));
    }
    const metrics = byId('gov-metrics');
    metric(metrics, t('Güvenlik puanı', 'Security score'), current.score == null ? '—' : Number(current.score).toFixed(1));
    metric(metrics, t('Puanlanan kritik bulgu', 'Scored critical findings'), current.critical);
    metric(metrics, t('Kalite sorunu olan kayıt', 'Records with issues'), current.affected + ' / ' + current.records);
    metric(metrics, t('Doğrulama gerekli', 'Needs validation'), center.summary.needs_validation);
    const empty = t('Gösterilecek kayıt yok.', 'No records available.');
    function paginate(parent, rows, draw, size = 25) {
        const toolbar = add(parent, 'div', undefined, 'gov-actions');
        const search = add(toolbar, 'input');
        search.type = 'search';
        search.placeholder = t('Kayıtlarda ara', 'Search records');
        search.setAttribute('aria-label', search.placeholder);
        const count = add(toolbar, 'span');
        count.setAttribute('role', 'status');
        let filtered = rows, start = 0;
        const prev = button(toolbar, labels.previous_page, () => { start -= size; render(); });
        const next = button(toolbar, labels.next_page, () => { start += size; render(); });
        const body = add(parent, 'div');
        function render() {
            const end = Math.min(start + size, filtered.length);
            count.textContent = end ? (start + 1) + '–' + end + ' / ' + filtered.length : empty;
            prev.disabled = start === 0;
            next.disabled = end >= filtered.length;
            body.replaceChildren();
            if (end) draw(body, filtered.slice(start, end));
        }
        search.addEventListener('input', () => {
            const q = normalize(search.value.trim());
            filtered = rows.filter(row => normalize(Array.isArray(row) ? row.join(' ') : row.search).includes(q));
            start = 0;
            render();
        });
        render();
    }
    function table(title, headers, rows, note, heat = false) {
        const parent = article(title, note);
        if (!rows.length) { add(parent, 'p', empty); return; }
        paginate(parent, rows, (body, slice) => {
            const grid = add(add(body, 'div', undefined, 'gov-scroll'), 'table');
            const head = grid.createTHead().insertRow();
            headers.forEach(h => add(head, 'th', h).scope = 'col');
            const tbody = grid.createTBody();
            slice.forEach(cells => {
                const tr = tbody.insertRow();
                cells.forEach((value, i) => {
                    const td = tr.insertCell();
                    td.textContent = value ?? '—';
                    if (heat && i >= 4 && value > 0) {
                        const density = value / Math.max(1, cells[2] + cells[3]);
                        td.style.backgroundColor = 'rgba(239, 89, 54,' + Math.min(.82, .18 + density * .65) + ')';
                    }
                });
            });
        });
    }
    const sumRisk = u => u.critical + u.high + u.medium + u.low + u.unknown;
    const units = [...data.organization.units].sort((a, b) => sumRisk(b) - sumRisk(a));
    function organizationTree() {
        const section = article(t('Birim ağacı','Organizational units'),t('Alt birimlerin toplamları üst birimlere dahildir.',
            'Parent totals include child units.'));
        if (!units.length) { add(section, 'p', empty); return; }
        const tree = new Map();
        units.forEach(unit => {
            let level = tree;
            for (const [depth, part] of unit.path.entries()) {
                if (!level.has(part)) level.set(part,{users:0,computers:0,children:new Map(),departments:[]});
                const branch = level.get(part);
                branch.users += unit.users;
                branch.computers += unit.computers;
                if (depth === unit.path.length - 1 && unit.department) branch.departments.push(unit);
                level = branch.children;
            }
        });
        function draw(parent, branches) {
            branches.forEach((branch, name) => {
                const box = add(parent,'details',undefined,'gov-branch');
                const summary = add(box,'summary',name.startsWith('[') ? label(name) : name);
                add(summary,'span',branch.users + ' ' + label('users') + ' · ' + branch.computers + ' ' + label('computers'));
                box.addEventListener('toggle',()=>{
                    if (!box.open || box.dataset.drawn) return;
                    box.dataset.drawn = '1';
                    branch.departments.forEach(u=>add(box,'p',u.department + ' · ' + u.users + ' / ' + u.computers));
                    draw(box,branch.children);
                });
                if (parent === section && branches.size < 6) box.open = true;
            });
        }
        draw(section, tree);
    }
    function heatmap() {
        table(t('Organizasyon haritası ve risk yoğunluğu', 'Organization and risk density'),
            ['OU', t('Departman', 'Department'), label('users'), label('computers'), ...['critical','high','medium','low','unknown'].map(label)],
            units.map(u => [u.ou, u.department || '—', u.users, u.computers, u.critical, u.high, u.medium, u.low, u.unknown]),
            t('Renk, nesne başına puanlanan bulgu sayısını gösterir. Tek bir birimle eşleştirilemeyen bulgu sayısı ',
              'Color shows scored findings per object. Findings without a unique unit ') + data.organization.unmapped, true);
    }
    function treemap() {
        const parent = article(t('Birime göre risk dağılımı', 'Risk distribution by unit'),
            t('Alan, puanlanan bulgu sayısıyla orantılıdır.', 'Area is proportional to the number of scored findings.'));
        const items = units.filter(sumRisk).map(u => ({name: [u.ou, u.department].filter(Boolean).join(' · '), n: sumRisk(u)})).sort((a,b) => b.n - a.n);
        if (!items.length) { add(parent, 'p', empty); return; }
        const total = list => list.reduce((n, item) => n + item.n, 0);
        if (items.length > 24) items.push({name: t('Diğer', 'Other'), n: total(items.splice(23))});
        const plot = add(parent, 'div', undefined, 'gov-treemap');
        let color = 0;
        function split(list, x, y, w, h) {
            if (list.length === 1) {
                const item = list[0], tile = add(plot, 'div', undefined, 'gov-tile');
                Object.assign(tile.style, {left:x+'%', top:y+'%', width:w+'%', height:h+'%',
                    background:['#116760','#89422c','#305e93','#60518a','#805520'][color++ % 5]});
                tile.title = item.name + ' (' + item.n + ')';
                tile.setAttribute('aria-label', tile.title);
                if (h > 13 && w > 10) add(tile, 'div', item.name);
                add(tile, 'span', item.n);
                return;
            }
            let n = 1, weight = list[0].n;
            const all = total(list);
            while (n < list.length - 1 && weight < all / 2) weight += list[n++].n;
            const part = weight / all, wide = w * 2 > h;
            const dw = wide ? w * part : w, dh = wide ? h : h * part;
            split(list.slice(0, n), x, y, dw, dh);
            split(list.slice(n), wide ? x + dw : x, wide ? y : y + dh, wide ? w - dw : w, wide ? h : h - dh);
        }
        split(items, 0, 0, 100, 100);
    }
    function sankey() {
        const parent = article(t('Bulgu kategorileri ve etkilenen sistemler', 'Finding categories and affected systems'),
            t('Sankey diyagramı en sık görülen 12 ilişkiyi gösterir. Akış genişliği bulgu sayısıyla orantılıdır.',
              'Sankey diagram of the 12 most frequent relationships. Width represents finding count.'));
        const flows = data.organization.flows.slice(0, 12);
        if (!flows.length) { add(parent, 'p', empty); return; }
        function svg(parent, tag, attrs) {
            const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
            Object.entries(attrs).forEach(([k,v]) => el.setAttribute(k, v));
            parent.appendChild(el);
            return el;
        }
        const height = 150 + 26 * flows.length;
        const canvas = svg(add(parent, 'div', undefined, 'gov-scroll'), 'svg',
            {viewBox:'0 0 920 '+height, role:'img', 'aria-label':parent.querySelector('h4').textContent});
        const scale = 120 / flows.reduce((n,f) => n + f.count, 0);
        function column(key, x, color) {
            const nodes = new Map();
            for (const f of flows) nodes.set(f[key], {n:(nodes.get(f[key])?.n || 0) + f.count});
            const gap = (height - 120) / nodes.size;
            let top = gap / 2;
            nodes.forEach((node, name) => {
                const h = node.n * scale;
                svg(canvas, 'rect', {x, y:top, width:9, height:h, fill:color, rx:2});
                const text = svg(canvas, 'text', {x:x < 400 ? x-9 : x+18, y:top+h/2+4, fill:'#dbe6f5',
                    'text-anchor':x < 400 ? 'end':'start', 'font-size':13});
                text.textContent = (name.length > 29 ? name.slice(0,28)+'…' : name) + ' · ' + node.n;
                svg(text, 'title', {}).textContent = name;
                node.y = top;
                top += h + gap;
            });
            return nodes;
        }
        const left = column('category', 270, '#65cebc'), right = column('target', 640, '#ffac72');
        flows.forEach(f => {
            const a = left.get(f.category), b = right.get(f.target), width = f.count * scale;
            const y1 = a.y + width / 2, y2 = b.y + width / 2;
            const line = svg(canvas, 'path', {d:'M279 '+y1+' C455 '+y1+' 465 '+y2+' 640 '+y2,
                stroke:'#69b6ba', 'stroke-width':width, opacity:.46, fill:'none'});
            svg(line, 'title', {}).textContent = f.category + ' → ' + f.target + ' · ' + f.count;
            a.y += width; b.y += width;
        });
    }
    function age(value) {
        const minutes = Math.floor((Date.parse(center.generated_at) - Date.parse(value)) / 60000);
        if (!Number.isFinite(minutes) || minutes < -5) return labels.unknown;
        const format = new Intl.RelativeTimeFormat(tr ? 'tr' : 'en');
        if (minutes < 60) return format.format(-Math.max(0, minutes), 'minute');
        if (minutes < 1440) return format.format(-Math.floor(minutes / 60), 'hour');
        return format.format(-Math.floor(minutes / 1440), 'day');
    }
    const cards = data.cards.map(card => {
        const f = names.get(card.id) || {};
        return {...card, finding:f, search:[f.title, f.affected_object, card.id, card.rule, card.source, label(f.finding_status)].join(' ')};
    });
    function drawCard(container, card) {
        const f = card.finding;
        const item = add(container, 'article', undefined, 'gov-card');
        add(item, 'h4', f.title || card.rule);
        add(item, 'p', [f.affected_object, label(card.severity), card.id].join(' · '));
        const facts = add(item, 'div', undefined, 'gov-facts');
        metric(facts, t('Kural kimliği', 'Rule ID'), card.rule);
        metric(facts, t('Kural sürümü', 'Rule version'), card.version);
        metric(facts, t('Kanıt kalitesi', 'Evidence quality'), label(card.quality));
        metric(facts, card.time_basis === 'scan' ? t('Tarama yaşı', 'Scan age') : t('Kanıt yaşı', 'Evidence age'), age(card.collected_at));
        metric(facts, t('İncelenen ön koşullar', 'Prerequisites checked'), card.verified + ' / ' + card.required);
        metric(facts, t('Çelişki', 'Conflict'), card.conflict ? t('Var', 'Detected') : t('Kaydedilmedi', 'None recorded'));
        metric(facts, t('Eksik doğrulama', 'Missing validation'), card.missing.map(label).join(', ') || '—');
        metric(facts, t('Sonuç', 'Result'), label(f.finding_status) + (f.exception_status === 'active' ? ' · '+label('accepted') : ''));
        const actions = add(item, 'div', undefined, 'gov-actions');
        const detail = add(item, 'div', undefined, 'gov-detail');
        detail.hidden = true;
        function reveal(key, text) {
            detail.hidden = !detail.hidden && detail.dataset.key === key;
            detail.dataset.key = key;
            detail.textContent = text;
        }
        button(actions, t('Kanıtları gör', 'View evidence'), () => reveal('evidence', [
            card.source + ' → ' + card.rule + ' → ' + label(f.finding_status),
            card.collected_at, card.chain.map(label).join(' → '), card.fields.join(', '),
            ...Object.entries(card.facts).map(([key,value]) => key + ' = ' + (value === '' ? '∅' : value)),
            card.fingerprint
        ].filter(Boolean).join('\n')));
        button(actions, t('Geçmiş', 'History'), () => {
            const lines = card.history.map(h => h.at + ' · ' + label(h.state));
            if (card.reviewed_at) lines.push(card.reviewed_at + ' · ' + label(f.review_status));
            reveal('history', lines.join('\n') || t('Kayıtlı değişiklik yok. Geçmiş için --history-db kullanın.',
                'No recorded changes. Enable --history-db for history.'));
        });
        const review = button(actions, t('İnceleme başlat', 'Start review'), () => {
            const select = byId('review-finding');
            select.value = card.id;
            select.dispatchEvent(new Event('change'));
            window.navigateToTab('finding-validation');
            select.focus({preventScroll:true});
        });
        review.disabled = !names.has(card.id);
    }
    function evidence(rows = cards) {
        const parent = article(t('Bulgu doğrulama detayları', 'Finding verification details'),
            t('Kalite, kanıta dayalı bir tahmindir. Kapsam, geçerli incelemede yanıtlanan ön koşulları sayar. Yaş rapor zamanına göredir.',
              'Quality is heuristic. Coverage counts prerequisites answered in a valid review. Ages are relative to report generation.'));
        paginate(parent, rows, (body, slice) => slice.forEach(c => drawCard(body, c)), 10);
    }
    const ldapControls = data.controls.filter(c => ['ldap_signing','channel_binding'].includes(c.control));
    function controls(rows = data.controls) {
        const title = t('LDAP ve Active Directory kontrol kanıtları', 'LDAP and Active Directory control evidence');
        const section = article(title, t(
            'Sonuçlar rapor tarihindeki kanıt kapsamını gösterir. LDAP envanteri tek başına güncel yama durumunu veya bir CVE’nin varlığını doğrulamaz.',
            'Results describe evidence coverage at report time. LDAP inventory alone cannot confirm patch status or the presence of a CVE.'));
        const actions = add(section, 'div', undefined, 'gov-actions');
        button(actions, t('Hedef ayrıntıları','Target details'), () => {
            byId('coverage-reset').click();
            window.navigateToTab('scan-coverage');
        });
        for (const [name, url] of [
            [t('Microsoft güvenlik güncellemeleri','Microsoft Security Update Guide'), 'https://msrc.microsoft.com/update-guide/'],
            [t('Microsoft LDAP belgeleri','Microsoft LDAP documentation'), 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing']
        ]) {
            const link = add(actions, 'a', name + ' ↗');
            link.href = url;
            link.rel = 'noreferrer noopener';
            link.target = '_blank';
        }
        table(t('Kontrol başına değerlendirme sayıları','Checks per control'),
            [t('Kontrol','Control'),label('secure'),label('insecure'),label('conflicting'),label('not_applicable'),
             label('unknown'), t('Kanıt yok','No evidence'), t('Süresi dolmuş','Stale')],
            rows.map(c => [c.control, c.secure,c.insecure,c.conflicting,c.not_applicable,c.unknown,c.missing,c.stale]),
            t('Kanıtı olmayan ve süresi dolmuş kayıtlar bilinmeyenlere dahildir. Aynı hedef için birden fazla politika olabilir.',
              'Unknown includes missing and stale evidence. A target can have several policies.'));
    }
    const pages = {
        overview() { organizationTree(); heatmap(); treemap(); sankey(); },
        evidence,
        controls,
        quality() {
            table(t('Dizin veri kalitesi', 'Directory data quality'),
                [t('Koleksiyon','Collection'), '#', labels.target, t('Sorun','Issue'), t('Alan','Field')],
                data.quality.issues.map(i => [label(i.collection),i.index,i.target,label(i.issue),i.field]),
                t('Mükerrer alanlar inceleme gerektirir. Aynı kayıt özette bir kez sayılır.',
                  'Duplicates require review. Each affected record counts once in the summary.'));
        },
        lifecycle() {
            const life = data.lifecycle;
            table(t('Hesap yaşam döngüsü', 'Account lifecycle'), [labels.target, t('Gözlem','Observation'), t('Alan','Field')],
                life.issues.map(i => [i.account,label(i.issue),i.field]),
                [label(life.hr_status), life.hr_collected_at, t('Eşleşen hesap ', 'Matched accounts ') + life.matched,
                 t('İK karşılaştırması için --hr-file kullanın.', 'Use --hr-file for HR comparison.')].filter(Boolean).join(' · '));
        },
        gpo() {
            table(t('Politika tutarlılığı','Policy consistency'),
                [labels.target, t('Gözlem','Observation'), labels.status, t('Ayar','Setting'),t('Önceki GPO','Earlier GPO'),'GPO'],
                data.gpo.issues.map(i => [i.target,label(i.issue),label(i.status),i.field,i.previous,i.gpo]),
                t('Değerlendirilen hedef sayısı ', 'Targets evaluated ') + data.gpo.targets +
                t('. Çakışmalar öncelik kurallarıyla kasıtlı olarak çözülmüş olabilir. OU bağlantısının olmaması tek başına kullanılmadığını göstermez.',
                  '. Overlap can reflect intentional precedence. A policy without OU links may still be in use.'));
        },
        feedback() {
            table(t('İncelenmesi önerilen kurallar','Rules to review'),
                [t('Kural','Rule'),t('Sürüm','Version'),t('İncelenen','Reviewed'),labels.false_positive,'%',t('Öneri','Action')],
                data.feedback.map(r => [r.rule,r.version,r.reviewed,r.false_positive,r.share,r.flag?t('İncele','Inspect'):'—']),
                t('Her bulgu ve kural sürümü için son geçerli karar sayılır. En az 3 karar ve %50 yanlış pozitif oranı inceleme önerisi üretir. Puan değişmez.',
                  'Latest valid decision per finding and rule version. At least 3 decisions and 50% false positives trigger review. Scores remain unchanged.'));
        },
        domains() {
            table(t('Etki alanı karşılaştırması','Domain comparison'),
                [t('Etki alanı','Domain'), t('Puan','Score'),t('Puanlanan','Scored'),label('critical'), t('Kayıt','Records'),
                 t('Sorunlu kayıt','Affected records'), '%',t('Veri toplama','Collection'),t('Kapsam','Scope'),'UTC'],
                data.domains.map(d => [d.domain,d.score,d.supported,d.critical,d.records,d.affected,
                    d.records ? (100*d.affected/d.records).toFixed(1) : '—',label(d.collection),label(d.scope),d.collected_at]),
                t('Ek raporlar için --compare-domain kullanın. Farklı kapsam ve tarihler karşılaştırmayı sınırlar.',
                  'Use --compare-domain to add reports. Different scopes and dates limit comparability.'));
        },
        plugins() {
            table(t('Kurum kuralları','Organization rules'), ['ID', t('Sürüm','Version'),t('Kural','Rule'),t('Eşleşen','Matched'),
                t('Eşleşmeyen','Unmatched'),labels.unknown],data.rules.map(r => [r.id,r.version,r.title,r.matched,r.unmatched,r.unknown]),
                data.saved_rules ? label('saved') : t('JSON kuralları için --rule-file, yüklü modüller için --audit-plugin kullanın.',
                    'Use --rule-file for JSON rules and --audit-plugin for installed modules.'));
            data.reports.forEach(report => table(report.title, report.columns, report.rows, report.plugin));
        }
    };
    const nav = byId('gov-nav');
    function open(page, rows) {
        view.replaceChildren();
        byId('gov-answer').textContent = '';
        nav.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.page === page)));
        pages[page](rows);
    }
    nav.querySelectorAll('button').forEach(b => b.addEventListener('click', () => open(b.dataset.page)));
    function ask(input) {
        const q = normalize(input).trim();
        const answer = byId('gov-answer');
        if (/puan|score/.test(q) && !/bulgu|finding/.test(q)) {
            open('domains');
            answer.textContent = t('Güvenlik puanı ', 'Security score ') + (current.score ?? labels.unknown);
            return;
        }
        if (/en (fazla|cok|riskli)|most (risk|finding)/.test(q) && /birim|departman|unit|department/.test(q)) {
            open('overview');
            const totals = new Map();
            const dept = /departman|department/.test(q);
            units.forEach(u=>{
                const name = dept ? u.department : u.ou;
                if (name) totals.set(name,(totals.get(name) || 0)+sumRisk(u));
            });
            const top = [...totals.entries()].sort((a,b)=>b[1]-a[1])[0];
            answer.textContent = top && top[1] ? top[0] + ' · ' + top[1] + t(' puanlanan bulgu',' scored findings') : empty;
            return;
        }
        if (/ldap|active directory|kontrol kanit|control evidence/.test(q)) {
            const rows = /ldap/.test(q) ? ldapControls : data.controls;
            open('controls', rows);
            const gaps = rows.reduce((n,c) => n + c.unknown + c.conflicting, 0);
            answer.textContent = rows.length ? t('Bilinmeyen veya çelişkili kontroller · ', 'Unknown or conflicting checks · ') + gaps : empty;
            return;
        }
        const intents = [
            [/yanlis pozitif|false positive|inceleme egilim/, 'feedback', data.feedback.filter(f => f.flag).length, t('İnceleme önerilen kural', 'Flagged rules')],
            [/mukerrer|duplicate/, 'quality', data.quality.counts.duplicate || 0, t('Mükerrer alan kaydı','Duplicate field records')],
            [/kalite|quality|hatali kayit/, 'quality',current.affected,t('Sorunlu kayıt','Affected records')],
            [/ayril|isten cik|departed/, 'lifecycle', data.lifecycle.issues.filter(i=>i.issue==='departed_enabled').length,t('Ayrılış sonrası etkin hesap','Enabled after departure')],
            [/yasam|lifecycle|personel/, 'lifecycle', data.lifecycle.issues.length, t('Yaşam döngüsü gözlemi','Lifecycle observations')],
            [/gpo|politika|policy/, 'gpo',data.gpo.issues.length,t('Politika gözlemi','Policy observations')],
            [/etki alani|domain/, 'domains',data.domains.length,t('Etki alanı','Domains')],
            [/kurum kurali|eklenti|plugin/, 'plugins',data.rules.length,t('Kurum kuralı','Organization rules')],
            [/kullanici|users?\b/, 'overview',units.reduce((s,u)=>s+u.users,0),label('users')],
            [/bilgisayar|computers?\b/, 'overview',units.reduce((s,u)=>s+u.computers,0), label('computers')],
            [/departman|birim|organizasyon|organization/, 'overview',units.length,t('OU ve departman grubu','OU and department groups')]
        ];
        const targeted = cards.filter(c=>{
            const name = normalize(c.finding.affected_object);
            return name.length >= 3 && q.split(/[ ,?']+/).includes(name);
        });
        for (const [pattern, page, count, title] of intents) {
            if (targeted.length || (page === 'overview' && /bulgu|risk|finding/.test(q))) continue;
            if (!pattern.test(q)) continue;
            open(page);
            const gap = page === 'lifecycle' && data.lifecycle.hr_status !== 'compared';
            answer.textContent = title + ' · ' + (gap ? label(data.lifecycle.hr_status) : count);
            return;
        }
        const level = [['critical',/kritik|critical/],['high',/yuksek|high/],['medium',/orta|medium/],['low',/dusuk|low/]].find(([,re])=>re.test(q));
        const pending = /dogrulama|bekleyen|pending|validation/.test(q);
        const all = /bulgu|risk|finding/.test(q);
        if (q && !targeted.length && !level && !pending && !all && !cards.some(c=>normalize(c.search).includes(q))) {
            answer.textContent = t('Sorgu tanınmadı. Örnekleri veya bir hedef adını kullanın.', 'Unknown query. Try an example or a target name.');
            return;
        }
        const rows = (targeted.length ? targeted : cards).filter(c => (!pending || c.finding.finding_status === 'needs_validation')
            && (!level || ((pending || c.supported) && c.severity === level[0]))
            && (targeted.length || level || pending || all || normalize(c.search).includes(q)));
        open('evidence', rows);
        answer.textContent = (pending ? labels.needs_validation : level ? label(level[0]) : t('Bulgu','Findings')) + ' · ' + rows.length;
    }
    byId('gov-assistant').addEventListener('submit', e => {e.preventDefault(); ask(byId('gov-query').value);});
    for (const q of tr ? ['Kaç kritik bulgu var?', 'Mükerrer kayıtlar', 'Doğrulama bekleyenler', 'GPO sorunları', 'LDAP kanıtları']
        : ['How many critical findings?', 'Duplicate records', 'Pending validation', 'GPO issues', 'LDAP evidence']) {
        button(byId('gov-examples'),q,()=>{byId('gov-query').value=q;ask(q);});
    }
    document.addEventListener('click', e=>{
        const trigger = e.target.closest('[data-governance-finding_id],[data-governance-type]');
        if (!trigger) return;
        const id = trigger.getAttribute('data-governance-finding_id');
        open('evidence', cards.filter(c => id ? c.id === id : c.finding.type === trigger.dataset.governanceType));
        window.navigateToTab('governance');
    });
    const present = byId('gov-present');
    const slides = [heatmap, treemap, sankey];
    let slide = 0;
    function showSlide(index) {
        slide = (index + slides.length) % slides.length;
        view.replaceChildren();
        slides[slide]();
        byId('gov-position').textContent = (slide+1) + ' / ' + slides.length;
        root.scrollTop = 0;
    }
    function stop() {
        root.classList.remove('presenting');
        byId('gov-controls')?.remove();
        present.textContent = t('Sunum modu','Present');
        if (document.fullscreenElement === root) document.exitFullscreen();
        open('overview');
    }
    present.addEventListener('click', () => {
        if (root.classList.contains('presenting')) { stop(); return; }
        root.classList.add('presenting');
        const bar = add(present.parentNode,'div',undefined,'gov-header');
        bar.id = 'gov-controls';
        button(bar, '←',()=>showSlide(slide-1)).setAttribute('aria-label',labels.previous_page);
        add(bar,'span').id = 'gov-position';
        button(bar, '→',()=>showSlide(slide+1)).setAttribute('aria-label',labels.next_page);
        present.textContent = t('Sunumu kapat','Exit presentation');
        showSlide(0);
        root.requestFullscreen?.().catch(()=>{}); // The fixed layout also works where fullscreen is unavailable.
    });
    document.addEventListener('fullscreenchange',()=>{if (!document.fullscreenElement && root.classList.contains('presenting')) stop();});
    document.addEventListener('keydown', e=>{
        if (!root.classList.contains('presenting')) return;
        if (e.key === 'Escape') stop();
        if (e.key === 'ArrowRight') showSlide(slide+1);
        if (e.key === 'ArrowLeft') showSlide(slide-1);
    });
    open('overview');
});
