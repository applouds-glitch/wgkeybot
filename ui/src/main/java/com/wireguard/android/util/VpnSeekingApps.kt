/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

/**
 * The split-tunnel screen's one-tap preset: apps known to look for a VPN, plus a few
 * Russian services that need no tunnel ([Category.LOCAL_SERVICES]).
 *
 * Russian banks, state services, marketplaces and the like look for a VPN on the
 * phone and refuse to work or flag the session (the user, 2026-12-12: "Да, сделай",
 * then the wider "маркетплейсы, такси, карты и соцсети как минимум"). Measured on
 * the Pixel the same day: an app excluded from our VPN gets the plain Wi-Fi as its
 * active network (no VPN transport), goes out from the home address and finds no
 * local proxy port; but it can still enumerate the networks and see `tun0` and a
 * VPN, and see that a VPN app is installed. Android gives that away and we cannot
 * hide it. So the preset defeats the address check and the usual "is my network a
 * VPN" check, not a determined one, and the screen says so.
 *
 * In the Exclude tab only: the preset adds the listed apps that the screen lists
 * (installed, exact package name) to the selection and takes nothing away; the user
 * still presses Apply and can untick any of them. In the Include tab these apps are
 * already outside the VPN by being unselected, so the action is not offered there.
 *
 * Sources, every package checked against one:
 *  - RKS Global, "Detecting Surveillance in 30 Popular Russian Apps" (April 2026,
 *    static APK analysis; its update of 2026-04-30: all 30 detect a VPN) — the
 *    report's APK table gives the 30 package names marked [RKS] below;
 *  - installed on the test phone, 2026-12-12 — [phone];
 *  - the store listing fetched on 2026-12-12 (RuStore
 *    `rustore.ru/catalog/app/<package>`, and Google Play where the app is still
 *    there), title and developer matching — [store].
 * Leave a package out rather than guess one: a wrong name selects nothing. The
 * wizard's own list before 2026-12-12 (`SplitTunnelPreset.BYPASS`, gone) had
 * several that no store knows (com.tinkoff.itinkoff, ru.vtb24.mobileandroid,
 * ru.gosuslugi.app, …), so the wizard ticked nothing for those apps.
 *
 * The first-launch wizard starts from this list too ([wizardStart]), so there is
 * one list to keep right.
 */
internal object VpnSeekingApps {
    enum class Category(
        /**
         * Whether the preset selects this category. Browsers and mail are listed as
         * data, but a browser sent around the VPN without the user asking for it
         * stops opening the blocked sites it is used for, which nobody expects from
         * a one-tap preset (2026-12-12, with the preset). They tick it by hand.
         */
        val byDefault: Boolean = true,
    ) {
        BANKS_FINANCE,
        GOVERNMENT,
        MARKETPLACES_DELIVERY,
        TAXI_MAPS,
        SOCIAL_MESSENGERS,
        VIDEO_MUSIC,
        OPERATORS,
        STORES,

        /**
         * Carried over from the first-launch wizard's list of 2026 (the user's call,
         * 2026-12-12: "Да, верни"), which had them as local services that need no
         * tunnel and are only slowed by one. No source says these look for a VPN;
         * they are here for that other reason. Operators' own apps go with OPERATORS.
         */
        LOCAL_SERVICES,
        BROWSERS_MAIL(byDefault = false),
    }

    data class App(val packageName: String, val category: Category)

    val APPS: List<App> = listOf(
        // Banks and finance
        App("ru.sberbankmobile", Category.BANKS_FINANCE), // [RKS] СберБанк Онлайн
        App("ru.sberbank.investor", Category.BANKS_FINANCE), // [phone] СберИнвестиции
        App("com.idamob.tinkoff.android", Category.BANKS_FINANCE), // [RKS] Т-Банк
        App("ru.tinkoff.investing", Category.BANKS_FINANCE), // [phone] Т-Инвестиции
        App("ru.vtb24.mobilebanking.android", Category.BANKS_FINANCE), // [RKS] ВТБ Онлайн
        App("ru.vtb.invest", Category.BANKS_FINANCE), // [phone] ВТБ Мои Инвестиции
        App("ru.alfabank.mobile.android", Category.BANKS_FINANCE), // [RKS] Альфа-Банк
        App("ru.alfadirect.app", Category.BANKS_FINANCE), // [phone] Альфа-Инвестиции
        App("ru.gazprombank.android.mobilebank.app", Category.BANKS_FINANCE), // [phone] Газпромбанк
        App("ru.sovcomcard.halva.v1", Category.BANKS_FINANCE), // [phone] Халва – Совкомбанк
        App("ru.sovcombank.investor", Category.BANKS_FINANCE), // [phone] Совкомбанк Инвестиции
        App("ru.ozon.fintech.finance", Category.BANKS_FINANCE), // [phone] Ozon Банк
        App("ru.nspk.mirpay", Category.BANKS_FINANCE), // [RKS] Mir Pay
        App("ru.nspk.sbpay", Category.BANKS_FINANCE), // [store] СБПэй, АО «НСПК»
        App("ru.yoo.money", Category.BANKS_FINANCE), // [store] ЮMoney, НКО «ЮМани»
        App("com.yandex.bank", Category.BANKS_FINANCE), // [store] Яндекс Пэй, ООО «Яндекс»
        App("ru.raiffeisennews", Category.BANKS_FINANCE), // [store] Райффайзен Онлайн
        // Pochta Bank's own app under the package of Leto Bank, its name until 2016;
        // RuStore names a person as the developer, the listing itself the bank.
        App("ru.letobank.Prometheus", Category.BANKS_FINANCE), // [store] Почта Банк
        App("logo.com.mbanking", Category.BANKS_FINANCE), // [store] ПСБ
        App("ru.rshb.dbo", Category.BANKS_FINANCE), // [store] Россельхозбанк
        App("ru.mkb.mobile", Category.BANKS_FINANCE), // [store] МКБ Онлайн
        App("ru.bankuralsib.mb.android", Category.BANKS_FINANCE), // [store] Уралсиб Онлайн
        App("ru.akbars.mobile", Category.BANKS_FINANCE), // [store] Ак Барс Онлайн
        App("ru.bspb", Category.BANKS_FINANCE), // [store] Банк Санкт-Петербург
        App("ru.lewis.dbo", Category.BANKS_FINANCE), // [store] МТС Деньги (МТС Банк)
        App("ru.otpbank.mobile", Category.BANKS_FINANCE), // [store] ОТП Банк Онлайн
        App("ru.homecredit.mycredit", Category.BANKS_FINANCE), // [store] Хоум Банк
        App("cz.bsc.rc", Category.BANKS_FINANCE), // [store] Ренессанс Банк
        App("ru.simpls.brs2.mobbank", Category.BANKS_FINANCE), // [store] Русский Стандарт Онлайн
        // Government
        App("ru.rostel", Category.GOVERNMENT), // [RKS] Госуслуги
        App("ru.rtlabs.mobile.ebs.gosuslugi.android", Category.GOVERNMENT), // [phone] Госуслуги Биометрия
        App("ru.gosuslugi.auto", Category.GOVERNMENT), // [store] Госуслуги Авто
        App("ru.sigma.gisgkh", Category.GOVERNMENT), // [store] Госуслуги Дом
        App("ru.gosuslugi.culture", Category.GOVERNMENT), // [store] Госуслуги Культура
        App("com.gnivts.selfemployed", Category.GOVERNMENT), // [store] Мой налог
        App("ru.fns.lkfl", Category.GOVERNMENT), // [store] Налоги ФЛ
        App("ru.mos.app", Category.GOVERNMENT), // [store] Моя Москва (mos.ru)
        App("ru.altarix.mos.pgu", Category.GOVERNMENT), // [store] Госуслуги Москвы
        App("com.programmisty.emiasapp", Category.GOVERNMENT), // [store] ЕМИАС.ИНФО
        // Marketplaces and delivery
        App("com.wildberries.ru", Category.MARKETPLACES_DELIVERY), // [RKS] Wildberries
        App("ru.ozon.app.android", Category.MARKETPLACES_DELIVERY), // [RKS] Ozon
        App("ru.beru.android", Category.MARKETPLACES_DELIVERY), // [RKS] Яндекс Маркет
        App("ru.megamarket.marketplace", Category.MARKETPLACES_DELIVERY), // [RKS] Мегамаркет
        App("ru.foodfox.client", Category.MARKETPLACES_DELIVERY), // [RKS] Яндекс Еда
        App("ru.sbcs.store", Category.MARKETPLACES_DELIVERY), // [RKS] Самокат
        App("com.avito.android", Category.MARKETPLACES_DELIVERY), // [RKS] Авито
        // Taxi and maps
        App("ru.yandex.taxi", Category.TAXI_MAPS), // [RKS] Яндекс Go
        App("ru.yandex.yandexmaps", Category.TAXI_MAPS), // [RKS] Яндекс Карты
        App("ru.dublgis.dgismobile", Category.TAXI_MAPS), // [RKS] 2ГИС
        // Social networks and messengers
        App("ru.oneme.app", Category.SOCIAL_MESSENGERS), // [RKS] MAX
        App("com.vkontakte.android", Category.SOCIAL_MESSENGERS), // [RKS] ВКонтакте
        App("ru.ok.android", Category.SOCIAL_MESSENGERS), // [RKS] Одноклассники
        App("ru.zen.android", Category.SOCIAL_MESSENGERS), // [RKS] Дзен
        // Video and music
        App("com.vk.vkvideo", Category.VIDEO_MUSIC), // [RKS] VK Видео
        App("ru.rutube.app", Category.VIDEO_MUSIC), // [RKS] RUTUBE
        App("ru.kinopoisk", Category.VIDEO_MUSIC), // [RKS] Кинопоиск
        App("ru.yandex.music", Category.VIDEO_MUSIC), // [RKS] Яндекс Музыка
        App("com.uma.musicvk", Category.VIDEO_MUSIC), // [RKS] VK Музыка
        // Operators
        App("ru.megafon.mlk", Category.OPERATORS), // [RKS] МегаФон
        App("ru.mts.mymts", Category.OPERATORS), // [RKS] Мой МТС
        App("ru.beeline.services", Category.OPERATORS), // [store +GP] билайн, ПАО «ВымпелКом»; from the old wizard list
        App("ru.tele2.mytele2", Category.OPERATORS), // [store +GP] t2 (Tele2); from the old wizard list
        // Stores
        App("ru.vk.store", Category.STORES), // [RKS] RuStore
        // Local services from the old wizard list (Category.LOCAL_SERVICES)
        App("ru.hh.android", Category.LOCAL_SERVICES), // [store +GP] hh: поиск работы, Headhunter
        App("ru.cian.main", Category.LOCAL_SERVICES), // [store +GP] Циан, Cian.ru
        App("ru.rzd.pass", Category.LOCAL_SERVICES), // [store +GP] РЖД Пассажирам, ОАО «РЖД»
        // Парковки Москвы, now named «Парковки России», Дептранс Москвы. The old list's
        // ru.mos.parking is in no store.
        App("ru.mosparking.appnew", Category.LOCAL_SERVICES), // [store +GP]
        // Browsers and mail: listed, not selected by the preset (Category.byDefault)
        App("com.yandex.browser", Category.BROWSERS_MAIL), // [RKS] Яндекс Браузер
        App("ru.mail.mailapp", Category.BROWSERS_MAIL), // [RKS] Почта Mail
    )

    /** What one tap selects. */
    val PRESELECTED: Set<String> =
        APPS.filter { it.category.byDefault }.mapTo(LinkedHashSet()) { it.packageName }

    enum class Result { ADDED, ALREADY_SELECTED, NONE_INSTALLED }

    /**
     * @param selection the selection after the tap: the old one plus [added].
     * @param added the preset apps the screen lists that were not selected, in the
     *   screen's order; this is the count the screen reports.
     * @param alreadySelected the preset apps the screen lists that were selected before.
     */
    data class Outcome(val selection: Set<String>, val added: List<String>, val alreadySelected: Int) {
        val result: Result
            get() = when {
                added.isNotEmpty() -> Result.ADDED
                alreadySelected > 0 -> Result.ALREADY_SELECTED
                else -> Result.NONE_INSTALLED
            }
    }

    /**
     * The tap: every app in [listed] (the screen's list: installed apps, exact
     * package names) that the preset selects joins [selected]. Nothing is removed,
     * and an app the screen does not list is ignored.
     */
    fun addTo(listed: Collection<String>, selected: Collection<String>): Outcome {
        val before = selected.toSet()
        val inPreset = listed.distinct().filter { it in PRESELECTED }
        val added = inPreset.filter { it !in before }
        return Outcome(
            selection = before + added,
            added = added,
            alreadySelected = inPreset.size - added.size,
        )
    }

    /**
     * What the first-launch wizard's tab opens with (the user, 2026-12-12: "Да,
     * переведи"): "selected apps bypass the VPN" starts from the preset, ticked where
     * [listed] (the picker's installed apps) has them — the same rule as a tap on an
     * empty selection; "only selected apps use the VPN" starts empty. Browsers and
     * mail stay out here too ([Category.byDefault]), though the wizard's old list had
     * Yandex Browser as a "local service only slowed by a VPN": excluded without a
     * word, it stops opening the blocked sites a browser is used for.
     */
    fun wizardStart(excluded: Boolean, listed: Collection<String>): Set<String> =
        if (excluded) addTo(listed, emptyList()).selection else emptySet()
}
