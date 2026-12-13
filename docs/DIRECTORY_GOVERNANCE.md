# Dizin denetimi

HTML raporunda **Dizin denetimi** sekmesini açın. Türkçe için `--lan tr` kullanın. Aşağıdaki örnek mevcut bir AtilKurt JSON raporunu çevrimdışı işler. İsteğe bağlı dosyaları ve bunların seçeneklerini çıkarabilirsiniz.

```sh
python AtilKurt.py -d example.com --lan tr \
  --offline-snapshot envanter.json --output ic-rapor.html --json-export denetim.json \
  --rule-file kurallar.json --hr-file personel.json --history-db gecmis.sqlite3 \
  --compare-domain diger-domain.json --evidence-pack kanit.zip \
  --anonymous-report paylasim.html
```

Yeni analizlerde aynı seçenekler kullanılabilir. `--offline-snapshot` ile çalışırken LDAP bağlantısı açılmaz. Kurallar, personel dosyası ve karşılaştırma raporlarında mevcut `--require-signed-evidence` ve `--trusted-key` ayarları geçerlidir. Tam raporun JSON çıktısındaki `product_workspace.governance` alanı kartları, grafikleri ve özetleri içerir.

## Görünümler ve sınırlar

- **Veri kalitesi** kullanıcı, grup, bilgisayar ve GPO kayıtlarındaki eksik kimlikleri, hatalı DN ve e-posta biçimlerini, tarih ve hesap durumu çelişkilerini, tekrarlanan değerleri gösterir. Aynı kaydın birden fazla sorunu olabilir. Özet her kaydı bir kez sayar. Paylaşımlı posta adresleri gibi kasıtlı tekrarları inceleyin.
- **Organizasyon** OU ağacını, departmanları ve nesne sayılarını gösterir. Isı haritası nesne başına puanlanan bulgu sayısını, treemap alanı toplam bulgu sayısını gösterir. 24 birim aşıldığında ilk 23 dışındakiler gruplanır. Belirsiz hedefler birime atanmaz. Sankey en sık görülen 12 kategori ve hedef ilişkisini gösterir. Sunum modunda ok tuşlarıyla ilerleyin, Esc ile çıkın.
- **Bulgu kanıtları** bölümünde kaynak, kural ve sürüm, kanıt parmak izi, mevcut alanlar, kalite tahmini, çelişkiler ve inceleme durumu yer alır. Yaş, rapor üretim zamanına göre hesaplanır. Doğrudan gözlem tarihi yoksa tarama yaşı ayrı etiketlenir. Kapsam, geçerli bir incelemede yanıtlanan ön koşulların oranıdır. Eski kayıtlarda kaynak alanları sınırlı olabilir.
- **İnceleme başlat** ilgili bulguyu doğrulama formunda açar. Karar dosyasını indirip sonraki çalıştırmaya `--review-file kararlar.json` ile verin. Kalıcı geçmiş için aynı `--history-db` dosyasını kullanın. Kart en son 20 durum değişikliğini gösterir.
- **İnceleme eğilimleri** her etki alanı, kural sürümü ve bulgu için son geçerli kararı sayar. En az üç ayrı kararda yanlış pozitif oranı %50 veya üzerindeyse kural incelemeye önerilir. Bu öneri puanı değiştirmez ve bulgu gizlemez. Karar verilmeyen bulgular orana girmez.
- **Etki alanları** görünümünde `--compare-domain` her ek JSON için tekrarlanabilir. Ek raporların puanları ve kayıt sayıları özetlenir. Nesneler birleştirilmez. Değerlendirme tarihi, kapsam ve veri toplama durumunu puanla birlikte karşılaştırın.
- **Çevrimdışı rapor asistanı** rapor içindeki bilgileri Türkçe ve İngilizce sorgu kalıplarıyla filtreler. Harici modele veya ağa ihtiyaç duymaz. “Kaç kritik bulgu var?”, “En çok bulgu hangi departmanda?”, “Mükerrer kayıtlar”, “LDAP kanıtları”, “Doğrulama bekleyenler” ve “ayse01 bulguları” örneklerini deneyin.

## LDAP, Active Directory ve GPO kanıtları

**LDAP ve AD kanıtları** kayıtlı kontrollerin sonuçlarını özetler. Aynı hedef için birden çok politika kontrolü bulunabilir. Süresi dolan veya hiç alınamayan kanıtlar bilinmeyenlerin alt kümesidir. Tarihi geçersiz veya gelecekte olan kanıtlar da doğrulama sağlamaz. **Hedef ayrıntıları** her kaydın gerekçesini, kaynak sayısını ve varsa geçerli ölçüm zamanını açar.

Mevcut kanıt dosyalarının biçimleri için [kontrol kılavuzuna](SECURITY_CONTROLS.md) bakın. LDAP envanterinden yama veya CVE durumu çıkarılmaz. Rapor [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/) ve [Microsoft LDAP belgesine](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) bağlantı verir. Bağlantılar yalnızca tıklandığında açılır. Çevrimdışı rapor yeni duyuruları indirmez.

GPO tutarlılığı bölümünde bağlantı gözlemi, devre dışı politikalar ve [GPO bağlamı](PENTEST_WORKFLOWS.md) sağlandığında aynı hedefteki tekrarlanan ve farklı ayarlar gösterilir. `--gpo-context` ile bağlam, gerekirse `--rsop-file` ile hedefe bağlı gözlem ekleyin. OU bağlantısının gözlemlenmemesi tek başına kullanım dışı olduğunu göstermez. Uygulanmadığı düşünülen GPO için eksiksiz bağlam, açık bir uygulanan politika listesi ve son 30 güne ait RSoP gerekir. Yalnızca ayar değerleri içeren gözlemle politika yokluğu çıkarılmaz.

## Kurum kuralları

`kurallar.json` örneği aşağıdadır. Tüm koşullar sağlandığında bulgu doğrulama kuyruğuna girer. Kural tanımı değiştiğinde eski kanıt parmak izi geçersiz olur. Kararların sürüm bazında izlenebilmesi için kuralı değiştirirken sürümü de artırın.

```json
{
  "schema_version": 1,
  "rules": [{
    "id": "HR-17", "version": "1.2", "title": "E-posta bilgisi eksik",
    "severity": "medium", "collection": "users",
    "all": [{"field": "mail", "op": "missing"}]
  }]
}
```

- JSON dosyası en fazla 200 kural içerebilir. Eklenti kuralları aynı sınıra dahildir. Kural başına 1–10 koşul ve toplam 10.000 eşleşme desteklenir. Önem düzeyleri `low`, `medium`, `high` ve `critical` değerleridir.
- `missing` ve `present` değer almaz. `eq`, `ne`, `contains`, `starts_with` ve `ends_with` için `value` ekleyin. Karşılaştırmalar büyük/küçük harf duyarsızdır. Kaydın şemasında bulunmayan alan bilinmeyendir. Kaydedilmiş boş alan `missing` ile eşleşebilir. Okuma yetkisinin eksik olabileceğini inceleyin.
- `users`, `groups`, `computers` ve `gpos` için izin verilen alanlar [FIELDS](../analysis/organization_rules.py) içinde listelenir. JSON kuralları kod çalıştırmaz.
- Çevrimdışı yeniden üretimde kayıtlı kural ve eklenti sonuçları korunur. Yeni bir kural dosyası veya eklenti belirtildiğinde kurum kuralları ve eklenti tabloları yeniden oluşturulur. Devam etmesi gereken dosyayı ve eklentileri birlikte verin.

## Hesap yaşam döngüsü

`personel.json` örneğindeki tarihi kendi envanterinizin toplama zamanına göre değiştirin.

```json
{
  "schema_version": 1,
  "domain": "example.com",
  "collected_at": "2026-12-13T10:00:00+03:00",
  "employees": [
    {"account": "ayse01", "start": "2024-06-01", "department": "Finans", "title": "Uzman"},
    {"account": "ali02", "start": "2023-01-01", "end": "2026-12-01"}
  ]
}
```

`account` benzersiz bir sAMAccountName olmalıdır. `end` çalışanın artık aktif olmadığı ilk gündür. Karşılaştırma taramanın UTC gününe göre yapılır. İK ve tarama zamanları arasındaki fark `--evidence-max-age-days` sınırını aşarsa karşılaştırma yapılmaz. Varsayılan sınır 30 gündür. Departman ve unvan farkları olası görev değişikliği için inceleme gerektirir. Kısmi envanterde görülemeyen hesap başka bir birimde olabilir. İK girdisi olmadan yalnızca dizinden anlaşılabilen süre sonu kontrolü çalışır. Önceki İK sonuçları yeniden kullanıldığında rapor bunu belirtir.

## Kurulu Python eklentileri

Ayrı bir Python paketinde aşağıdaki `pyproject.toml` ve `birimler.py` dosyalarını oluşturun. Paketi AtilKurt ile aynı Python ortamına kurun ve `--audit-plugin birimler` ekleyin.

```toml
[project]
name = "kurum-raporu"
version = "1.0"

[project.entry-points."atilkurt.audit"]
birimler = "birimler:rapor"
```

```python
def rapor(envanter):
    adet = len(envanter["users"])
    return {"reports": [{"title": "Kapsam", "columns": ["Kayıt", "Adet"],
                         "rows": [["Kullanıcı", adet]]}]}
```

Eklenti, izin verilen envanter alanlarının kopyasını alır. `reports` yanında yukarıdaki biçimde bir `rules` listesi döndürebilir. En fazla 20 eklenti, eklenti başına 10 tablo ve toplam 1 MiB tablo verisi kabul edilir. Tablo başına 12 sütun ve 10.000 satır sınırı vardır. Yalnızca adı belirtilen kurulu eklentiler yüklenir. **Python eklentileri uygulamanın yetkileriyle çalışır.** Yalnızca güvendiğiniz paketleri kullanın.

## Denetim ve paylaşım

- `--evidence-pack kanit.zip` envanter ve kapsam özeti, bulgu dizini, mevcut ISO 27001 eşlemeleri, KVKK teknik inceleme özeti ve kurum içi sonuçları içerir. `manifest.json` her dosyanın SHA-256 özetini taşır. `--signing-key` verildiğinde manifest imzalanır. ZIP şifrelenmez. Kanıtlar uygunluk kararını denetçiye bırakır.
- `--anonymous-report paylasim.html` yalnızca sabit başlıklar ve toplam sayılardan oluşturulur. Küçük gruplarda toplamlardan çıkarım yapılabileceğini değerlendirin. Dış paylaşım öncesi bu dosyayı ayrıca inceleyin.
- Tam HTML ve JSON raporlarını, İK dosyasını, veritabanını ve ZIP paketini kurum içinde koruyun. Tam raporlar hesap adı, departman, unvan, hedef adı ve inceleme bilgileri içerebilir. Uygulama dosyaları otomatik olarak göndermez.
