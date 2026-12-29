/**
 * Curated intelligence datasets for Layers 2, 3, and 4:
 * - 230+ major disposable / burner email domains
 * - Free-mail consumer providers
 * - Role-based / catch-all-risk local-parts
 * - Common domain typo dictionary + Levenshtein distance matcher
 * - MX hostname provider fingerprinting
 */

export const DISPOSABLE_DOMAINS = new Set([
    '0-mail.com', '0815.ru', '0clickemail.com', '10mail.org', '10minutemail.co.za',
    '10minutemail.com', '10minutemail.de', '10minutemail.net', '10minutemail.org',
    '10minemail.com', '123-m.com', '1ce.us', '1chuan.com', '1mail.ml', '1pad.de',
    '20email.eu', '20mail.it', '20minutemail.com', '20minutemail.it', '2prong.com',
    '30minutemail.com', '33mail.com', '3d-painting.com', '4warding.com', '4warding.net',
    '4warding.org', '5mail.cf', '60minutemail.com', '675hosting.com', '6ip.us',
    '6url.com', '75hosting.com', '7tags.com', '9ox.net', 'a-bc.net', 'afrobacon.com',
    'ag.us.to', 'ajaxapp.net', 'amilegit.com', 'amiri.net', 'amiriindustries.com',
    'anonbox.net', 'anonymbox.com', 'antichef.com', 'antichef.net', 'antispam.de',
    'armyspy.com', 'baxomale.ht.cx', 'beefmilk.com', 'binkmail.com', 'bio-muesli.net',
    'bobmail.info', 'bodhi.lawlita.com', 'bofthew.com', 'brefmail.com', 'broadbandninja.com',
    'bsnow.net', 'bugmenot.com', 'bumpymail.com', 'burnermail.io', 'buyusedlibrarybooks.org',
    'byom.de', 'casualdx.com', 'centermail.com', 'centermail.net', 'chogmail.com',
    'choicemail1.com', 'clrmail.com', 'cmail.net', 'cmail.org', 'coldemail.info',
    'cool.fr.nf', 'correo.blogos.net', 'cosmorph.com', 'courriel.fr.nf', 'courrieltemporaire.com',
    'crapmail.org', 'cuvox.de', 'curryworld.de', 'dacoolest.com', 'dandikmail.com',
    'dayrep.com', 'dcemail.com', 'deadaddress.com', 'deadspam.com', 'delikkt.de',
    'despam.it', 'despammed.com', 'devnullmail.com', 'dfgh.net', 'digitalsanctuary.com',
    'discard.email', 'discardmail.com', 'discardmail.de', 'disposable.cf', 'disposable.ga',
    'disposable.ml', 'disposableaddress.com', 'disposableemailaddresses.com', 'disposableinbox.com',
    'dispose.it', 'disposeamail.com', 'disposemail.com', 'dispostable.com', 'dm.w3internet.co.uk',
    'dodgeit.com', 'dodgit.com', 'donemail.ru', 'dontreg.com', 'dontsendmespam.de',
    'drdrb.com', 'dropcake.de', 'dropmail.me', 'dump-email.info', 'dumpandjunk.com',
    'dumpmail.de', 'dumpyemail.com', 'e4ward.com', 'easytrashmail.com', 'einrot.com',
    'email60.com', 'emaildienst.de', 'emailgo.de', 'emailias.com', 'emailigo.de',
    'emailinfive.com', 'emailmiser.com', 'emailondeck.com', 'emailsensei.com', 'emailtemporanea.com',
    'emailtemporanea.net', 'emailtemporar.ro', 'emailtemporario.com.br', 'emailthe.net', 'emailtmp.com',
    'emailto.de', 'emailwarden.com', 'emailx.at.hm', 'emailxfer.com', 'emeil.in',
    'emeil.ir', 'emz.net', 'ephemail.net', 'etranquil.com', 'etranquil.net', 'etranquil.org',
    'evopo.com', 'explodemail.com', 'fakeinbox.com', 'fakeinformation.com', 'fakemail.fr',
    'fakemailgenerator.com', 'fastacura.com', 'fastchevy.com', 'fastchrysler.com', 'fastkawasaki.com',
    'fastmazda.com', 'fastmitsubishi.com', 'fastnissan.com', 'fastsubaru.com', 'fastsuzuki.com',
    'fasttoyota.com', 'fastyamaha.com', 'filzmail.com', 'fizmail.com', 'fleckens.hu',
    'fr33mail.info', 'frapmail.com', 'front14.org', 'fux0ringduh.com', 'garliclife.com',
    'get1mail.com', 'get2mail.fr', 'getairmail.com', 'getmails.eu', 'getnada.com',
    'getonemail.com', 'getonemail.net', 'ghosttexter.de', 'girlsundertheinfluence.com', 'gishpuppy.com',
    'gomail.in', 'goemailgo.com', 'gorillaswithdirtyarmpits.com', 'gotmail.com', 'gotmail.net',
    'gotmail.org', 'gotti.otherinbox.com', 'great-host.in', 'greensloth.com', 'grr.la',
    'gsrv.co.uk', 'guerillamail.biz', 'guerillamail.com', 'guerillamail.de', 'guerillamail.info',
    'guerillamail.net', 'guerillamail.org', 'guerrillamail.biz', 'guerrillamail.com', 'guerrillamail.de',
    'guerrillamail.info', 'guerrillamail.net', 'guerrillamail.org', 'guerrillamailblock.com', 'gustr.com',
    'harakirimail.com', 'hat-geld.de', 'hatespam.org', 'herp.in', 'hidemail.de',
    'hidzz.com', 'hmamail.com', 'hochsitze.com', 'hopemail.biz', 'hotpop.com',
    'hulapla.de', 'ieatspam.eu', 'ieatspam.info', 'ieh-mail.de', 'imails.info',
    'inbox.si', 'inboxalias.com', 'inboxclean.com', 'inboxclean.org', 'inboxkitten.com',
    'incognitomail.com', 'incognitomail.net', 'incognitomail.org', 'insorg-mail.info', 'instant-mail.de',
    'instantemailaddress.com', 'ipoo.org', 'irish2me.com', 'iwi.net', 'jetable.com',
    'jetable.fr.nf', 'jetable.net', 'jetable.org', 'jnxjn.com', 'jourrapide.com',
    'junk1e.com', 'kasmail.com', 'kaspop.com', 'keepmymail.com', 'killmail.com',
    'killmail.net', 'klassmaster.com', 'klzlk.com', 'koszmail.pl', 'kurzepost.de',
    'letthemeatspam.com', 'lhsdv.com', 'lifebyfood.com', 'link2mail.net', 'litedrop.com',
    'lol.ovpn.to', 'lookugly.com', 'lopl.co.cc', 'lortemail.dk', 'lr78.com',
    'lroid.com', 'm4ilweb.info', 'maboard.com', 'mail-temporaire.fr', 'mail.by',
    'mail.mezimages.net', 'mail2rss.org', 'mail333.com', 'mail4trash.com', 'mailbidon.com',
    'mailblocks.com', 'mailbucket.org', 'mailcat.biz', 'mailcatch.com', 'maildrop.cc',
    'maileater.com', 'mailed.in', 'mailexpire.com', 'mailfa.tk', 'mailforspam.com',
    'mailfreeonline.com', 'mailguard.me', 'mailin8r.com', 'mailinater.com', 'mailinator.com',
    'mailinator.net', 'mailinator.org', 'mailinator2.com', 'mailincubator.com', 'mailismagic.com',
    'mailme.ir', 'mailme.lv', 'mailme24.com', 'mailmetrash.com', 'mailmoat.com',
    'mailms.com', 'mailnator.com', 'mailnesia.com', 'mailnull.com', 'mailorg.org',
    'mailpick.biz', 'mailrock.biz', 'mailsac.com', 'mailscrap.com', 'mailshell.com',
    'mailsiphon.com', 'mailslite.com', 'mailtemp.info', 'mailtome.de', 'mailtothis.com',
    'mailtrash.net', 'mailtv.net', 'mailtv.tv', 'mailzilla.com', 'mailzilla.org',
    'makemetheking.com', 'mbx.cc', 'mega.zik.dj', 'meinspamschutz.de', 'meltmail.com',
    'messagebeamer.de', 'mezimages.net', 'mierdamail.com', 'mintemail.com', 'misterpinball.de',
    'moburl.com', 'mohmal.com', 'moncourrier.fr.nf', 'monemail.fr.nf', 'monmail.fr.nf',
    'msa.minsmail.com', 'mt2009.com', 'mt2014.com', 'mx0.wwwnew.eu', 'mycard.net.ua',
    'mycleaninbox.net', 'mymail-in.net', 'mypacks.net', 'mypartyclip.de', 'myphantomemail.com',
    'myspaceinc.com', 'myspaceinc.net', 'myspaceinc.org', 'myspacepimpedup.com', 'mytemp.email',
    'mytempemail.com', 'mytempmail.com', 'mytrashmail.com', 'nada.email', 'nada.ltd',
    'neomailbox.com', 'nepwk.com', 'nervmich.net', 'nervtmich.net', 'netmails.com',
    'netmails.net', 'netzidiot.de', 'neverbox.com', 'no-spam.ws', 'nobulk.com',
    'noclickemail.com', 'nogmailspam.info', 'nomail.pw', 'nomail.xl.cx', 'nomail2me.com',
    'nomorespamemails.com', 'nospam.ze.tc', 'nospam4.us', 'nospamfor.us', 'nospamthanks.info',
    'notmailinator.com', 'nowmymail.com', 'nurfuerspam.de', 'nus.edu.sg', 'objectmail.com',
    'obobbo.com', 'odaymail.com', 'oneoffemail.com', 'onewaymail.com', 'online.ms',
    'oopi.org', 'ordinaryamerican.net', 'otherinbox.com', 'ourklips.com', 'outlawspam.com',
    'ovpn.to', 'owlpic.com', 'pancakemail.com', 'pimpedupmyspace.com', 'pjjkp.com',
    'plexolan.de', 'poczta.onet.pl', 'politikerclub.de', 'poofy.org', 'pookmail.com',
    'privacy.net', 'proxymail.eu', 'prtnx.com', 'punkass.com', 'putthisinyourspamdatabase.com',
    'qq.com', 'quickinbox.com', 'rcpt.at', 'reallymymail.com', 'recode.me',
    'recursor.net', 'regbypass.com', 'rmqkr.net', 'royal.net', 'rppkn.com',
    'rtrtr.com', 's0ny.net', 'safe-mail.net', 'safersignup.de', 'safetymail.info',
    'safetypost.de', 'sandelf.de', 'saynotospams.com', 'schafmail.de', 'selfdestructingmail.com',
    'sendspamhere.com', 'sharedmailbox.org', 'sharklasers.com', 'shieldedmail.com', 'shiftmail.com',
    'shitmail.me', 'shortmail.net', 'sibmail.com', 'sinnlos-mail.de', 'slapsfromlastnight.com',
    'slaskpost.se', 'slopsbox.com', 'smellfear.com', 'snakemail.com', 'sneakemail.com',
    'sofimail.com', 'sofort-mail.de', 'sogetthis.com', 'soodonims.com', 'spam.la',
    'spam.su', 'spam4.me', 'spamavert.com', 'spambob.com', 'spambob.net',
    'spambob.org', 'spambog.com', 'spambog.de', 'spambog.ru', 'spambox.info',
    'spambox.us', 'spamcannon.com', 'spamcannon.net', 'spamcero.com', 'spamcon.org',
    'spamcorptastic.com', 'spamcowboy.com', 'spamcowboy.net', 'spamcowboy.org', 'spamday.com',
    'spamex.com', 'spamfree24.com', 'spamfree24.de', 'spamfree24.eu', 'spamfree24.info',
    'spamfree24.net', 'spamfree24.org', 'spamgourmet.com', 'spamgourmet.net', 'spamgourmet.org',
    'spamherelots.com', 'spamhereplease.com', 'spamhole.com', 'spamify.com', 'spaminator.de',
    'spamkill.info', 'spaml.com', 'spaml.de', 'spammotel.com', 'spamobox.com',
    'spamoff.de', 'spamslicer.com', 'spamspot.com', 'spamthis.co.uk', 'spamthisplease.com',
    'spamtrail.com', 'spamtroll.net', 'speed.1s.fr', 'supergreatmail.com', 'supermailer.jp',
    'suremail.info', 'teewars.org', 'teleworm.com', 'teleworm.us', 'temp-mail.io',
    'temp-mail.org', 'temp-mail.ru', 'tempail.com', 'tempalias.com', 'tempe-mail.com',
    'tempemail.biz', 'tempemail.co.za', 'tempemail.com', 'tempemail.net', 'tempinbox.co.uk',
    'tempinbox.com', 'tempmail.co', 'tempmail.de', 'tempmail.eu', 'tempmail.it',
    'tempmail.net', 'tempmail.us', 'tempmail2.com', 'tempmailaddress.com', 'tempmailer.com',
    'tempmailo.com', 'tempomail.fr', 'temporarily.de', 'temporarioemail.com.br', 'temporaryemail.net',
    'temporaryforwarding.com', 'temporaryinbox.com', 'temporarymailaddress.com', 'tempthe.net', 'thankyou2010.com',
    'thisisnotmyrealemail.com', 'throwam.com', 'throwawayemailaddress.com', 'throwawaymail.com', 'tilien.com',
    'tmail.ws', 'tmailinator.com', 'toiea.com', 'tradermail.info', 'trash-amil.com',
    'trash-mail.at', 'trash-mail.com', 'trash-mail.de', 'trash2009.com', 'trashdevil.com',
    'trashemail.de', 'trashmail.at', 'trashmail.com', 'trashmail.de', 'trashmail.me',
    'trashmail.net', 'trashmail.org', 'trashmail.ws', 'trashmailer.com', 'trashymail.com',
    'trashymail.net', 'trbvm.com', 'trialmail.de', 'trickmail.net', 'trillianpro.com',
    'turual.com', 'twinmail.de', 'tyldd.com', 'uggsrock.com', 'upliftnow.com',
    'uplipht.com', 'venompen.com', 'veryrealemail.com', 'viditag.com', 'viewcastmedia.com',
    'walala.org', 'walkmail.net', 'webemail.me', 'webm4il.info', 'wegwerfadresse.de',
    'wegwerfemail.com', 'wegwerfemail.de', 'wegwerfmail.de', 'wegwerfmail.info', 'wegwerfmail.net',
    'wegwerfmail.org', 'wh4f.org', 'whyspam.me', 'willselfdestruct.com', 'winemaven.info',
    'wronghead.com', 'wuzup.net', 'wuzupmail.net', 'wwwnew.eu', 'xagloo.com',
    'xemaps.com', 'xents.com', 'xmaily.com', 'xoxy.net', 'yep.it',
    'yogamaven.com', 'yopmail.com', 'yopmail.fr', 'yopmail.net', 'yuurok.com',
    'zehnminuten.de', 'zehnminutenmail.de', 'zippymail.info', 'zoaxe.com', 'zoemail.org',
    'zomg.info', 'tmpmail.org', 'tmpmail.net', 'moakt.com', 'mailhub.pw',
]);

// Remove qq.com and nus.edu.sg / poczta.onet.pl which are legitimate large providers, NOT disposable!
DISPOSABLE_DOMAINS.delete('qq.com');
DISPOSABLE_DOMAINS.delete('nus.edu.sg');
DISPOSABLE_DOMAINS.delete('poczta.onet.pl');

export const FREE_PROVIDER_DOMAINS = new Set([
    'gmail.com', 'googlemail.com',
    'outlook.com', 'hotmail.com', 'hotmail.co.uk', 'hotmail.fr', 'hotmail.de', 'hotmail.es',
    'live.com', 'live.co.uk', 'live.fr', 'msn.com', 'passport.com',
    'yahoo.com', 'yahoo.co.uk', 'yahoo.co.in', 'yahoo.fr', 'yahoo.de', 'yahoo.es', 'yahoo.it', 'yahoo.ca',
    'ymail.com', 'rocketmail.com', 'myyahoo.com',
    'icloud.com', 'me.com', 'mac.com',
    'proton.me', 'protonmail.com', 'protonmail.ch', 'pm.me',
    'aol.com', 'aim.com',
    'zoho.com', 'zohomail.com',
    'fastmail.com', 'fastmail.fm',
    'gmx.com', 'gmx.net', 'gmx.de', 'gmx.at', 'gmx.ch', 'web.de',
    'mail.com', 'email.com', 'usa.com',
    'yandex.com', 'yandex.ru', 'ya.ru',
    'mail.ru', 'bk.ru', 'inbox.ru', 'list.ru',
    'qq.com', '163.com', '126.com', 'sina.com', 'foxmail.com',
    'tutanota.com', 'tutanota.de', 'tutamail.com', 'tuta.io', 'tuta.com',
    'hey.com', 'duck.com', 'posteo.de', 'mailbox.org', 'mailfence.com', 'runbox.com',
    'rediffmail.com', 'naver.com', 'daum.net', 'seznam.cz', 'wp.pl', 'o2.pl', 'onet.pl', 'interia.pl',
    'libero.it', 'virgilio.it', 'orange.fr', 'free.fr', 'laposte.net', 'sfr.fr', 'wanadoo.fr',
    'btinternet.com', 'sky.com', 'virginmedia.com', 'comcast.net', 'verizon.net', 'att.net', 'sbcglobal.net',
    'cox.net', 'charter.net', 'earthlink.net', 'bellsouth.net', 'shaw.ca', 'rogers.com',
]);

export const ROLE_LOCAL_PARTS = new Set([
    'abuse', 'account', 'accounting', 'accounts', 'admin', 'administration', 'administrator',
    'admissions', 'ads', 'advertising', 'alerts', 'all', 'app', 'archive', 'billing',
    'bookings', 'bot', 'bounce', 'bounces', 'brand', 'business', 'careers', 'ceo', 'cfo',
    'channel', 'chat', 'community', 'compliance', 'concierge', 'connect', 'contact',
    'contactus', 'contracts', 'corp', 'corporate', 'crm', 'cs', 'customer', 'customers',
    'customerservice', 'customersupport', 'customercare', 'data', 'dev', 'developer',
    'developers', 'devops', 'digital', 'director', 'dns', 'donotreply', 'do-not-reply',
    'editor', 'editorial', 'email', 'enquiries', 'enquiry', 'enterprise', 'errors', 'events',
    'exec', 'executive', 'feedback', 'finance', 'founders', 'frontdesk', 'ftp', 'general',
    'growth', 'hello', 'help', 'helpdesk', 'hi', 'hostmaster', 'hr', 'info', 'information',
    'inquiries', 'inquiry', 'insurance', 'investor', 'investors', 'invoice', 'invoices',
    'it', 'jobs', 'legal', 'licensing', 'list', 'listserv', 'mail', 'mailbox', 'mailer',
    'mailer-daemon', 'mailerdaemon', 'main', 'maintenance', 'management', 'manager',
    'marketing', 'master', 'media', 'members', 'membership', 'messages', 'misc', 'news',
    'newsletter', 'no-reply', 'noreply', 'notifications', 'notify', 'office', 'onboarding',
    'operations', 'ops', 'order', 'orders', 'owner', 'partners', 'partnerships', 'pay',
    'payment', 'payments', 'payroll', 'people', 'permissions', 'planning', 'postmaster',
    'pr', 'press', 'privacy', 'procurement', 'product', 'production', 'projects', 'promo',
    'promotions', 'public', 'purchasing', 'qa', 'quality', 'reception', 'recruiting',
    'recruitment', 'refunds', 'register', 'registration', 'reply', 'reports', 'request',
    'requests', 'research', 'reservations', 'response', 'returns', 'revenue', 'risk',
    'root', 'sales', 'security', 'service', 'services', 'shipping', 'shop', 'signup',
    'social', 'spam', 'staff', 'store', 'studio', 'subscribe', 'subscriptions', 'success',
    'support', 'sysadmin', 'system', 'talent', 'tax', 'team', 'tech', 'technical', 'test',
    'testing', 'tickets', 'trade', 'training', 'treasury', 'unsubscribe', 'update',
    'updates', 'uucp', 'vendor', 'vendors', 'vip', 'web', 'webmaster', 'welcome', 'whois',
    'www',
]);

export const EXACT_TYPO_SUGGESTIONS = new Map([
    // Gmail
    ['gmial.com', 'gmail.com'],
    ['gamil.com', 'gmail.com'],
    ['gmali.com', 'gmail.com'],
    ['gmal.com', 'gmail.com'],
    ['gmaill.com', 'gmail.com'],
    ['gmil.com', 'gmail.com'],
    ['gnail.com', 'gmail.com'],
    ['gmaik.com', 'gmail.com'],
    ['gmail.co', 'gmail.com'],
    ['gmail.cm', 'gmail.com'],
    ['gmail.con', 'gmail.com'],
    ['gmail.om', 'gmail.com'],
    ['gmail.cmo', 'gmail.com'],
    ['gmail.ocm', 'gmail.com'],
    ['gmail.vom', 'gmail.com'],
    ['gmail.xom', 'gmail.com'],
    ['gmail.cim', 'gmail.com'],
    ['gmail.comm', 'gmail.com'],
    // Outlook
    ['outlok.com', 'outlook.com'],
    ['outllok.com', 'outlook.com'],
    ['outloo.com', 'outlook.com'],
    ['oulook.com', 'outlook.com'],
    ['otulook.com', 'outlook.com'],
    ['outlook.co', 'outlook.com'],
    ['outlook.cm', 'outlook.com'],
    ['outlook.con', 'outlook.com'],
    ['outlook.cmo', 'outlook.com'],
    // Hotmail
    ['hotmal.com', 'hotmail.com'],
    ['hotmial.com', 'hotmail.com'],
    ['hotamil.com', 'hotmail.com'],
    ['hotmaill.com', 'hotmail.com'],
    ['hotmil.com', 'hotmail.com'],
    ['htomail.com', 'hotmail.com'],
    ['homtail.com', 'hotmail.com'],
    ['hotmail.co', 'hotmail.com'],
    ['hotmail.cm', 'hotmail.com'],
    ['hotmail.con', 'hotmail.com'],
    // Yahoo
    ['yaho.com', 'yahoo.com'],
    ['yahooo.com', 'yahoo.com'],
    ['yahho.com', 'yahoo.com'],
    ['yhaoo.com', 'yahoo.com'],
    ['yaoo.com', 'yahoo.com'],
    ['uahoo.com', 'yahoo.com'],
    ['yahoo.co', 'yahoo.com'],
    ['yahoo.cm', 'yahoo.com'],
    ['yahoo.con', 'yahoo.com'],
    // iCloud
    ['iclod.com', 'icloud.com'],
    ['iclould.com', 'icloud.com'],
    ['icoud.com', 'icloud.com'],
    ['icluod.com', 'icloud.com'],
    ['icloud.co', 'icloud.com'],
    ['icloud.cm', 'icloud.com'],
    ['icloud.con', 'icloud.com'],
    // Proton
    ['protomail.com', 'protonmail.com'],
    ['protonmial.com', 'protonmail.com'],
    ['protonmal.com', 'protonmail.com'],
    ['protonmail.co', 'protonmail.com'],
    ['protn.me', 'proton.me'],
    // AOL / Live / MSN
    ['alo.com', 'aol.com'],
    ['aoll.com', 'aol.com'],
    ['aol.con', 'aol.com'],
    ['lve.com', 'live.com'],
    ['live.con', 'live.com'],
    ['msn.con', 'msn.com'],
]);

const TOP_SUGGESTION_TARGETS = [
    'gmail.com',
    'outlook.com',
    'hotmail.com',
    'yahoo.com',
    'icloud.com',
    'protonmail.com',
    'proton.me',
    'aol.com',
    'live.com',
    'zoho.com',
    'fastmail.com',
    'yandex.com',
];

function levenshtein(a, b) {
    if (a === b) return 0;
    const m = a.length;
    const n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;

    let prev = new Array(n + 1);
    let curr = new Array(n + 1);
    for (let j = 0; j <= n; j++) prev[j] = j;

    for (let i = 1; i <= m; i++) {
        curr[0] = i;
        for (let j = 1; j <= n; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            curr[j] = Math.min(
                prev[j] + 1,
                curr[j - 1] + 1,
                prev[j - 1] + cost,
            );
        }
        [prev, curr] = [curr, prev];
    }
    return prev[n];
}

/**
 * Checks whether `domain` looks like a typo of a major email provider.
 * Returns the suggested domain string or `null`.
 *
 * @param {string} domain
 * @returns {string | null}
 */
export function suggestDomainTypo(domain) {
    const d = String(domain || '').toLowerCase();
    if (!d) return null;
    if (TOP_SUGGESTION_TARGETS.includes(d) || FREE_PROVIDER_DOMAINS.has(d)) return null;

    const exact = EXACT_TYPO_SUGGESTIONS.get(d);
    if (exact) return exact;

    // Conservative edit-distance check (only distance 1, or 2 for longer domains >= 10 chars with matching TLD)
    const dDot = d.lastIndexOf('.');
    const dTld = dDot >= 0 ? d.slice(dDot + 1) : '';
    let bestTarget = null;
    let bestDist = Infinity;

    for (const target of TOP_SUGGESTION_TARGETS) {
        if (Math.abs(d.length - target.length) > 2) continue;
        const dist = levenshtein(d, target);
        if (dist === 0) return null;
        const tDot = target.lastIndexOf('.');
        const tTld = tDot >= 0 ? target.slice(tDot + 1) : '';
        const allowed = dist === 1 || (dist === 2 && target.length >= 10 && dTld === tTld);
        if (allowed && dist < bestDist) {
            bestDist = dist;
            bestTarget = target;
        }
    }
    return bestTarget;
}

/**
 * Returns true if the domain (or any parent domain for subdomains like `a.mailinator.com`)
 * matches the curated disposable domain list.
 *
 * @param {string} domain
 * @returns {boolean}
 */
export function isDisposableDomain(domain) {
    const d = String(domain || '').toLowerCase().replace(/\.+$/, '');
    if (!d) return false;
    if (DISPOSABLE_DOMAINS.has(d)) return true;
    const parts = d.split('.');
    for (let i = 1; i < parts.length - 1; i++) {
        if (DISPOSABLE_DOMAINS.has(parts.slice(i).join('.'))) return true;
    }
    return false;
}

/**
 * Returns true if the domain is a major consumer free-mail provider.
 * @param {string} domain
 * @returns {boolean}
 */
export function isFreeMailDomain(domain) {
    return FREE_PROVIDER_DOMAINS.has(String(domain || '').toLowerCase().replace(/\.+$/, ''));
}

/**
 * Returns true if the local-part represents a role/functional account.
 * Handles `+tag` sub-addressing (`support+vip@example.com` -> `support`).
 *
 * @param {string} localPart
 * @returns {boolean}
 */
export function isRoleLocalPart(localPart) {
    const raw = String(localPart || '').toLowerCase().trim();
    if (!raw) return false;
    const base = raw.split('+')[0];
    if (ROLE_LOCAL_PARTS.has(base)) return true;
    const stripped = base.replace(/[._-]/g, '');
    return ROLE_LOCAL_PARTS.has(stripped);
}

/**
 * Fingerprints the email hosting/gateway provider from MX hostnames.
 *
 * Returns one of:
 * `google_workspace`, `microsoft_365`, `proton`, `zoho`, `fastmail`,
 * `mimecast`, `proofpoint`, `icloud`, `yahoo`, `self_hosted`, or `none`.
 *
 * @param {string[]} mxHosts
 * @returns {string}
 */
export function fingerprintEmailProvider(mxHosts) {
    if (!Array.isArray(mxHosts) || mxHosts.length === 0) {
        return 'none';
    }
    const hosts = mxHosts.map((h) => String(h || '').toLowerCase().replace(/\.+$/, ''));
    const has = (re) => hosts.some((h) => re.test(h));

    if (has(/(?:^|\.)(?:pphosted\.com|ppe-hosted\.com|proofpoint\.com)$/)) return 'proofpoint';
    if (has(/(?:^|\.)mimecast\.com$/)) return 'mimecast';
    if (has(/(?:^|\.)(?:google\.com|googlemail\.com|aspmx\.l\.google\.com)$/) || has(/\.google\.com$/)) {
        return 'google_workspace';
    }
    if (has(/(?:^|\.)(?:mail\.protection\.outlook\.com|eo\.outlook\.com|outlook\.com|hotmail\.com)$/)) {
        return 'microsoft_365';
    }
    if (has(/(?:^|\.)(?:protonmail\.ch|proton\.me|protonmail\.com)$/)) return 'proton';
    if (has(/(?:^|\.)zoho\.(?:com|eu|in|com\.au|jp|ca)$/)) return 'zoho';
    if (has(/(?:^|\.)messagingengine\.com$/) || has(/(?:^|\.)fastmail\.com$/)) return 'fastmail';
    if (has(/(?:^|\.)mail\.icloud\.com$/) || has(/(?:^|\.)icloud\.com$/)) return 'icloud';
    if (has(/(?:^|\.)(?:yahoodns\.net|am0\.yahoodns\.net|yahoo\.com)$/)) return 'yahoo';

    return 'self_hosted';
}
