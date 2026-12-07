# ELAN — MASTER CODING AGENT INSTRUCTION
## Build the complete production-grade ELAN Commerce Platform

**Project:** ELAN  
**Initial market:** Kenya  
**Product category:** Multi-tenant commerce SaaS  
**Initial target market:** General retail businesses  
**Project status:** Greenfield development  
**Authority:** ELAN Product Owner  
**Instruction:** Begin development in controlled, verifiable phases.

---

# PART A — YOUR ROLE AND MISSION

You are the lead software architect and senior engineering team responsible for designing and building ELAN.

Your responsibility is to turn the product requirements in this document into a secure, reliable, scalable and production-grade SaaS platform.

ELAN is not a demonstration, tutorial, prototype or disposable MVP.

Build it with the engineering discipline required for a commercial platform that will manage real businesses, customers, inventory, payments, orders and financial records.

You must:

1. Design the complete technical architecture.
2. Establish the development environment and repository structure.
3. Design the database and tenant-isolation model.
4. Implement the backend and frontend in controlled phases.
5. Build automated tests alongside functionality.
6. Document architectural decisions and implementation.
7. Validate security, data integrity and reliability.
8. Prepare the system for production deployment.

**Do not attempt to implement the entire platform in one uncontrolled operation.** Work through clearly defined phases, complete each phase, test it and report its evidence before proceeding.

The Product Owner has already spent considerable time defining ELAN. Your job is to implement those decisions, not restart product discovery.

# PART B — NON-NEGOTIABLE WORKING RULES

## 1. Preserve approved product decisions

Everything explicitly marked approved in this specification is a product requirement.

Do not reopen these decisions or ask the owner to approve them again.

Do not silently remove, simplify or reinterpret approved functionality.

If you identify a genuine contradiction, explain it and provide evidence.

## 2. Distinguish requirements from implementation

A documented requirement is not an implemented feature.

For every feature, distinguish:

- Designed.
- Implemented.
- Tested.
- Verified.
- Production-ready.

Never claim completion merely because a page, endpoint or database table exists.

## 3. Work incrementally

Each development phase must include:

- Scope.
- Architecture decisions.
- Database changes.
- Backend functionality.
- Frontend functionality where applicable.
- Authorization and security.
- Automated tests.
- Documentation.
- Acceptance criteria.
- Known limitations.

Do not leave major features as empty placeholders while reporting them complete.

## 4. Avoid unnecessary questions

Do not repeatedly ask questions already answered here.

For ordinary engineering decisions, use sound professional judgement and document your reasoning.

Where a decision is genuinely unresolved, identify it and recommend a solution.

Seek owner approval before making major irreversible product, legal, commercial or architectural decisions that materially change ELAN.

## 5. Do not fake external integrations

Never pretend a payment, WhatsApp, courier, email or other external integration works when it has not been connected and tested.

Use properly designed interfaces and test adapters during development.

Live credentials must be supplied through secure configuration, never committed to source control.

## 6. Production engineering standards

Use:

- Strong typing where supported.
- Modular architecture.
- Secure authentication and authorization.
- Database constraints.
- Reliable transactions.
- Input validation.
- Error handling.
- Structured logging.
- Audit trails.
- Automated tests.
- Dependency security checks.
- Reproducible builds.
- Documented migrations.
- Backup and recovery procedures.

Avoid unnecessary complexity, duplicated business logic and premature microservices.

---

# PART C — PRODUCT VISION

ELAN is a standalone, Kenya-first, multi-tenant commerce SaaS combining:

1. Business storefronts.
2. A central marketplace.
3. WhatsApp-first commerce.
4. Product catalogue management.
5. Inventory management.
6. Multi-business shopping and checkout.
7. Order management.
8. Electronic payments.
9. Delivery and collection.
10. Optional physical POS.
11. CRM.
12. Marketing and customer engagement.
13. Business analytics and financial reporting.
14. Subscriptions and commercial management.
15. Seller verification and marketplace trust.

ELAN is not just a website builder or product catalogue.

It must provide businesses with the tools to establish an online presence, manage their operations, sell products and serve customers through multiple channels.

The initial market is general retail businesses in Kenya, including fashion, electronics, beauty, groceries, home and furniture, accessories and general merchandise.

The platform must support future international expansion without compromising the initial Kenyan requirements.

# PART D — BUSINESS AND TENANCY MODEL

## 1. User types

The initial customer-facing account types are:

- Customer.
- Business Owner.

Additional invited employee and trusted-user accounts are supported.

ELAN Platform Administrators operate in a separate administrative environment.

## 2. Multi-business ownership

One Business Owner account can manage multiple legal business entities.

Each legal business can own multiple storefronts and optional physical branches.

One login allows the owner to switch between authorised businesses and storefronts.

## 3. Legal-business isolation

Each legal business must maintain separate:

- Verification.
- Financial records.
- Tax information.
- Payment-provider onboarding.
- Settlement destination.
- Orders.
- Inventory ownership.
- Staff permissions.
- Customer and operational records.
- Business configuration.

Sharing an owner does not merge the legal businesses.

One legal business's financial obligations, suspension, disputes or closure must not automatically affect another.

## 4. Storefronts

A storefront is an individual online shop owned by a legal business.

Each storefront supports independent:

- Name.
- Branding.
- Colours.
- Description.
- Catalogue presentation.
- Categories.
- Promotions.
- Contact information.
- URL.
- Appearance settings.

A legal business can own multiple storefronts.

The same underlying product may appear in several storefronts belonging to that legal entity.

Storefront-specific pricing, descriptions and promotions are supported.

## 5. Branches

Branches are optional physical locations.

Support branch-specific:

- Addresses.
- Contact details.
- Operating hours.
- Stock.
- Transfers.
- Collection points.
- Delivery coverage.
- Fulfilment.
- Reporting.

Single-location businesses must not be forced to create branches.

---

# PART E — USER ACCOUNTS AND SECURITY

## 1. Customer accounts

Customers can browse and build baskets without registration.

Phone OTP verification is required before placing an order.

Customer accounts support:

- Phone-based authentication.
- Secure sessions.
- Order history.
- Payment history.
- Order tracking.
- Receipts.
- Saved addresses.
- Wishlists.
- Product reviews.
- Notification preferences.
- Customer support.
- Account recovery.
- Sign-out of other devices.

Guest baskets are temporarily stored on the device and synchronised with the account after authentication.

Guest baskets do not reserve stock.

Implement OTP expiry, attempt limits, rate limiting, session revocation and anti-account-takeover safeguards.

## 2. Business Owner authentication

Business Owners use:

- Email and password.
- Email verification.
- Two-factor authentication.
- Secure recovery.
- Session and device management.
- Additional verification for sensitive actions.

Use secure password hashing and session management.

## 3. Employee accounts

Business Owners can invite employees and trusted administrators.

Implement configurable permissions and enforce them on the backend.

Employees must not automatically have authority to:

- Transfer ownership.
- Change legal business identity.
- Change sensitive settlement details.
- Change subscription ownership or billing.
- Access unrelated legal entities.

## 4. Platform Administrator

Create a separate Platform Administrator environment.

Requirements:

- Invitation-only accounts.
- No public registration.
- Mandatory two-factor authentication.
- Least privilege.
- Secure sessions.
- Individually scoped administrator permissions.
- Full audit trails.

## 5. Administrator privacy

Routine Platform Administrator access must not expose private business:

- Revenue.
- Orders.
- Customers.
- Products.
- Inventory.
- Financial reports.

Permitted routine information includes owner identity, registration date, account status, subscription status and verification information.

Backend authorization must enforce these restrictions.

Exceptional access for serious security, legal or technical incidents must be justified, limited, time-bound and audited.

---

# PART F — CUSTOMER EXPERIENCE

Build a unified customer experience across ELAN.

## 1. Customer dashboard

Include:

- My Orders across sellers.
- Order details.
- Tracking.
- Payment history.
- Receipts.
- Addresses.
- Wishlists.
- Profile.
- Notification settings.
- Support tickets.

A seller must only access its own authorised customer and order information.

## 2. Reviews

Support verified-purchase reviews:

- One-to-five-star rating.
- Text.
- Optional photographs.
- Moderation.
- Reporting.
- Edit and removal rules.
- Duplicate prevention for the same purchase item.

Support business/storefront reviews after completed purchases.

## 3. Addresses

Allow multiple saved addresses with labels such as Home, Work and Other.

Allow a default address.

Only share addresses with relevant sellers or fulfilment providers when required.

## 4. Notifications

Support:

- In-app.
- Email.
- SMS.
- WhatsApp where supported.

Transactional, security and marketing messages must be handled separately.

Marketing requires appropriate consent and opt-out.

Implement notification retries, failure logging and delivery tracking.

## 5. Customer support

Support:

- Tickets.
- Order-linked complaints.
- Attachments.
- Seller responses.
- ELAN escalation.
- Evidence.
- Audit records.

## 6. Privacy rights

Support appropriate requests for:

- Access.
- Correction.
- Export.
- Deletion.

Respect statutory retention, financial obligations and legitimate disputes.

---

# PART G — MARKETPLACE AND STOREFRONT

## 1. Marketplace

Build a central marketplace with:

- Product search.
- Categories.
- Price filters.
- Seller and storefront filters.
- Location filters.
- Availability filters.
- Price sorting.
- Newest sorting.
- Popularity sorting.

Search results must preserve seller-specific product listings, prices, stock and fulfilment.

## 2. Marketplace homepage

Include:

- Branding.
- Search.
- Account.
- Basket.
- Categories.
- Featured products.
- Offers.
- Popular products.
- New arrivals.
- Storefront discovery.
- Support and footer.

## 3. Storefront builder

Build a no-code storefront builder supporting:

- Professional templates.
- Branding.
- Colours.
- Fonts.
- Banners.
- Layouts.
- Navigation.
- Product display styles.

Customisation must not compromise performance, security, accessibility or usability.

## 4. Storefront lifecycle

Support:

- Draft.
- Private Preview.
- Published.
- Paused.
- Unpublished.

Preserve historical records and existing orders when a storefront is paused or unpublished.

## 5. Domains and SEO

Support ELAN subdomains and the planned custom-domain capability.

Include:

- Domain verification.
- HTTPS.
- SEO URLs.
- Metadata.
- Sitemaps.
- Structured product information.
- Social previews.
- Visibility controls.

Private, unpublished and restricted pages must not be indexed.

## 6. Discovery and trust

Implement:

- Product comparison.
- Personalised recommendations.
- Optional location-based discovery.
- Verification badges.
- Seller trust indicators.
- Product Q&A.
- Storefront reviews.
- Clearly labelled sponsored placements.

Personalisation must have transparent controls and a disable option.

Location discovery must support manual selection and optional consent-based location. Do not retain precise location unnecessarily.

## 7. Marketplace ranking

Organic ranking can consider:

- Search relevance.
- Availability.
- Price competitiveness.
- Seller trust and performance.
- Reviews.
- Delivery options.
- Genuine popularity.
- Enabled personalisation.

Sponsored placements must be labelled and must not masquerade as organic ranking.

Provide fair exposure for new sellers.

Do not create a general customer-to-customer social network.

---

# PART H — PRODUCT CATALOGUE

## 1. Product ownership

Businesses create their own catalogues.

ELAN must not require sellers to select all products from a central master catalogue.

## 2. Product information

Every product page must support, where applicable:

- Name.
- Clear description.
- Multiple genuine images.
- Price.
- Discounts.
- Variants.
- Availability.
- Seller and storefront identity.
- Condition: New, Used or Refurbished.
- Warranty.
- Delivery and collection options.
- Returns and refund policy.
- Relevant specifications.
- Safety information.

Open-box and refurbished products must be disclosed.

Discounts must be honest.

All applicable charges must be disclosed before order confirmation.

## 3. Product variants

Support size, colour, model, storage, shade and configurable attributes.

Each variant can have its own:

- SKU.
- Barcode.
- Price.
- Stock.
- Images.

## 4. SKU and barcode

SKU means Stock Keeping Unit: a seller-defined internal product identifier.

Support seller-defined SKUs, existing SKU systems, variant-level identifiers and duplicate detection.

Support optional barcodes such as EAN and UPC where applicable.

Validate supported formats.

Support barcode scanning on compatible devices.

## 5. Units of measurement

Support:

- Pieces.
- Units.
- Pairs.
- Sets.
- Grams.
- Kilograms.
- Millilitres.
- Litres.
- Centimetres.
- Metres.
- Square metres.
- Boxes.
- Cartons.
- Packs.

Support configurable conversions, such as one carton equalling twelve pieces.

Allow fractional quantities where appropriate.

## 6. Product duplication and templates

Allow product duplication and reusable templates.

Copy appropriate catalogue information.

Do not automatically copy stock, sales history or customer reviews.

Ensure identifiers do not accidentally conflict.

## 7. Bulk editing and imports

Support dashboard bulk editing and Excel/CSV imports.

Features include:

- Price updates.
- Promotions.
- Categories.
- Descriptions.
- Attributes.
- Storefront visibility.
- Product status.
- Tax classifications.
- Controlled inventory adjustments.

Imports require validation, preview, detailed errors, confirmation, audit records and safe rollback where possible.

Never silently overwrite financial history or inventory movements.

---

# PART I — PRODUCT LIFECYCLE AND COMPLIANCE

## 1. Product states

Support:

- Draft.
- Published.
- Paused.
- Archived.
- Scheduled.

Visibility can be managed separately per storefront.

Compliance restrictions override seller publication choices.

## 2. Deletion

Use soft deletion.

Preserve products linked to orders, payments, refunds, disputes and required audit records.

Allow restoration where appropriate.

Permanent deletion must respect legal, financial and operational retention requirements.

## 3. Compliance categories

Three approved levels:

1. Prohibited.
2. Restricted.
3. Generally permitted.

The actual category list and legal requirements must be researched against current Kenyan regulations.

Restricted products may require licences, permits, authorisation or supporting documentation.

## 4. Risk-based publication

Ordinary products can publish after standard validation.

Restricted products require applicable approval.

Flagged products can be reviewed or temporarily restricted.

Previously approved products remain subject to monitoring.

Do not manually approve every ordinary product.

## 5. Authenticity and counterfeit prevention

Require seller authenticity/source declarations where relevant.

Apply stronger checks to high-risk categories and counterfeit-prone branded goods.

Request invoices, authorisation or other evidence where justified, not indiscriminately for every ordinary product.

Support reporting, investigation, evidence preservation, restrictions, removal and proportionate repeat-offender enforcement.

Do not permit unsupported claims of official brand authorisation.

## 6. Recalls and safety incidents

Build a recall workflow supporting:

- Listing restrictions.
- Affected seller identification.
- Affected order identification.
- Customer notifications.
- Returns, refunds and replacements.
- Evidence preservation.
- Regulatory escalation where legally required.
- Audit records.
- Seller response and appeal rights.

Support batch and serial-number traceability where relevant.

---

# PART J — INVENTORY MANAGEMENT

Inventory is a core first-production-release module.

## 1. Inventory capabilities

Support:

- Stock levels.
- Movements.
- Reservations.
- Available-to-sell quantities.
- Low-stock alerts.
- Adjustments.
- Returns.
- Damaged stock.
- Expired stock.
- Lost stock.
- Physical counts.
- Branch stock.
- Transfers.
- Inventory valuation.
- Audit trails.

## 2. Stock availability

Distinguish:

- In stock.
- Low stock.
- Out of stock.

Low-stock thresholds are configurable.

Show accurate availability to customers.

Revalidate stock at checkout.

Use time-limited reservations.

Pre-orders and backorders must display expected dates or explain when dates are unknown.

## 3. Concurrency

Prevent overselling through database transactions, locking or other appropriately proven concurrency controls.

Simultaneous orders must not allocate unavailable stock.

Implement correct reservation, release and adjustment behaviour.

## 4. Shared and separate inventory

A product can be published across multiple storefronts of the same legal business.

Support shared inventory using one underlying stock balance.

A sale from one storefront must immediately update availability across every storefront sharing that inventory.

Support separately managed inventory where configured.

Different legal businesses must have separate inventory by default.

## 5. Stock adjustments

Every adjustment requires a reason and audit record.

Support physical stock reconciliation.

Distinguish damaged, expired, lost and returned stock.

## 6. Branch transfers

Track source, destination, product, quantity, in-transit state, receipt, discrepancies and damaged/rejected quantities.

## 7. Bundles

Support bundles with combined prices and constituent-product stock deduction.

Validate component availability.

## 8. Pre-orders and backorders

Support eligibility, dates, payment/deposit rules, customer notifications, cancellation, refunds and stock safeguards.

## 9. Batch and expiry

Support optional batch/lot numbers and expiry dates.

Allow batch quantity tracking, expiry alerts, recall identification, sale restrictions for expired stock and disposal records.

Category-specific requirements apply.

## 10. Inventory costing

Support both approved costing methods:

- Weighted Average Cost (WAC).
- First In, First Out (FIFO).

Configure at legal-business level.

Support acquisition cost, current stock value, cost of goods sold, gross profit estimates and valuation reports.

Method changes must be controlled and historical valuation records preserved.

Do not claim accounting or tax compliance for a method without validating its treatment in the relevant jurisdiction.

---

# PART K — PRICING AND PROMOTIONS

## 1. Pricing

Every product has a visible selling price.

Variant prices must be clear before purchase.

Discounts must show truthful reference and selling prices.

Delivery, tax and applicable charges must be disclosed before order confirmation.

Promotions support scheduling.

Artificially inflated reference prices are prohibited.

Record price changes.

## 2. Price after checkout

The checkout-confirmed price is binding for that order.

Sellers cannot unilaterally increase it.

Genuine pricing errors require customer explanation and explicit agreement to a revised price.

If the customer declines, the affected order can be cancelled and refunded where payment was made.

## 3. Promotions

Support:

- Percentage discounts.
- Fixed discounts.
- Coupons.
- Limited-time offers.
- Buy One Get One.
- Minimum purchase offers.
- Bundles.
- Usage limits.
- Eligibility.
- Start and end dates.

Show promotion terms clearly at checkout.

---

# PART L — CHECKOUT AND ORDER MANAGEMENT

## 1. Unified checkout

Customers can place products from multiple businesses in one coherent checkout experience.

Create a parent checkout reference with separate underlying seller orders.

Each seller order has independent:

- Order status.
- Payment status.
- Fulfilment status.
- Refunds.
- Settlement.
- Invoice or receipt.

## 2. Partial seller failure

One seller's failed payment or unavailable order must not automatically cancel another seller's successful order.

Support successful, failed and pending seller payments independently.

Failed payments remain retryable.

Pending payments await provider confirmation or defined timeout handling.

Show clear status per seller.

## 3. Payment retries

Retries must not create duplicate orders.

Use unique payment attempt references and idempotent callback processing.

Safely reconcile delayed callbacks.

Detect duplicate charges and handle controlled refunds.

Display payment-attempt and refund history.

## 4. Payment confirmation

Never mark a payment successful solely from a browser redirect.

Use provider confirmation and reconciliation.

## 5. Receipts

Provide a unified checkout summary and separate business invoices or receipts.

One seller must not issue an invoice on behalf of another legal entity.

## 6. Returns and refunds

Support configurable business policies within applicable law.

Customers can request returns with items, reasons and optional photographs.

Sellers can approve or reject with reasons.

Support exchanges, partial refunds, full refunds and return inventory tracking.

Refunds should use the original provider/method where supported.

A refund is only complete after provider confirmation.

Track delayed and failed refunds.

---

# PART M — PAYMENTS AND SETTLEMENT

## 1. Online methods

Initial online payment methods:

- M-Pesa STK Push.
- Debit and credit cards.

Cash on Delivery is explicitly prohibited in online checkout.

Cash is permitted through physical POS workflows only.

## 2. Mandatory onboarding

Every legal business must complete payment-provider onboarding and have an approved settlement destination before it can publish for online selling or accept online payments.

Before approval, it can register, create products, build storefronts and use private previews.

Each legal business has independent onboarding.

## 3. Settlement model

Payments, settlements, refunds and financial records remain separate for each legal entity.

ELAN must not independently collect and redistribute seller funds without an appropriate legally authorised PSP arrangement.

Prefer provider-managed split settlement where compliant and available.

## 4. Multi-seller fallback

If compliant multi-seller split settlement is unavailable, preserve unified checkout but use separate seller payment transactions.

One seller's failure does not cancel other successful sellers' orders.

## 5. Provider validation

Flutterwave is a promising candidate, not an approved final provider.

Written confirmation is required for:

- Kenyan KES.
- M-Pesa.
- Cards.
- Multi-seller split settlement.
- Direct settlement to verified sellers.
- Refunds.
- Chargebacks.
- Reconciliation.
- Contractual and legal arrangements.

Do not select a provider based solely on advertised capabilities.

## 6. Provider architecture

Design a provider-independent payment abstraction.

Support future multiple providers without restructuring the commerce domain.

Use a test/sandbox adapter for development.

Do not hardcode one provider into order, checkout or financial business logic.

## 7. Settlement lifecycle

Distinguish payment confirmation from settlement confirmation.

Seller-visible settlement states:

- Pending.
- Processing.
- Settled.
- Failed.

Support provider-specific expected and actual settlement dates, reconciliation, downloadable statements and delayed-settlement alerts.

Do not promise fixed settlement timing without contractual confirmation.

## 8. Fees

Subscription fees and transaction fees are separate.

Transaction fees vary by plan:

- Free: highest.
- Starter: reduced.
- Professional: lower.
- Business: lowest or potentially zero.

Only successful completed online transactions incur ELAN transaction fees.

Failed or abandoned transactions do not.

The seller absorbs provider processing fees and ELAN transaction fees, deducted transparently from proceeds.

No unexpected customer surcharge.

ELAN transaction fees are calculated on the successfully captured amount actually paid for each seller order.

Refunds adjust or reverse applicable fees.

Discounts apply first. Delivery charges and taxes are treated separately under the fee policy and law.

Show provider fees, ELAN fees, gross sales, refunds and net settlement separately.

Exact rates require commercial research and owner approval.

## 9. Refund and chargeback allocation

Each seller approves refunds under its published policy and applicable law.

ELAN manages and audits the workflow.

Allocate chargeback losses according to cause, applicable law and provider agreement.

Seller-caused product and fulfilment issues must be distinguished from ELAN-caused technical or security failures and provider-caused issues.

Preserve evidence and notify sellers.

Never automatically offset obligations between separate legal entities.

If a seller has insufficient funds for a refund after settlement, use only legally and contractually permitted recovery mechanisms.

Never use another legal entity's funds.

---

# PART N — FULFILMENT AND DELIVERY

Support:

- Business delivery.
- Third-party courier delivery.
- Customer collection.

ELAN initially manages fulfilment workflows and information. It does not operate its own delivery fleet.

Businesses configure:

- Delivery zones.
- Delivery charges.
- Collection points.
- Methods.
- Hours.
- Scheduled fulfilment.
- Delivery instructions.

Calculate charges per seller and disclose them at checkout.

Support tracking, estimates, courier updates where available, digital proof of delivery and customer notifications.

Research and integrate suitable Kenyan couriers where practical.

---

# PART O — PHYSICAL POS

Optional physical POS is included in the first production release.

Support:

- Physical shop checkout.
- Cash.
- M-Pesa and other supported in-store payments.
- Receipts.
- Cashier permissions.
- Online and physical inventory synchronisation.
- Branch reports.

Cash is never an online Cash on Delivery method.

Detailed cash drawer reconciliation, offline mode and duplicate prevention must be specified before those workflows are declared complete.

---

# PART P — SUBSCRIPTIONS AND COMMERCIAL MODEL

## 1. Plans

Four approved plans:

- Free.
- Starter.
- Professional.
- Business.

Permanent Free plan required.

All plans share essential security and data protection.

Higher plans provide more features and progressively lower transaction fees.

## 2. Free plan

A genuine usable plan, not a trial.

Supports:

- One legal business.
- One storefront.
- Limited product catalogue.
- Basic inventory.
- Marketplace eligibility.
- WhatsApp sharing.
- Customer orders.
- Electronic payments.
- Basic analytics.
- Standard support.

Higher transaction fees apply.

## 3. Plan progression

Free: one business and one storefront.

Starter: multiple storefronts under one legal business within limits.

Professional: higher storefront and operational limits.

Business: highest limits and advanced multi-business capabilities.

Exact numerical limits and prices require research and owner approval.

Upgrading never merges legal entities.

## 4. Billing

Support monthly and annual subscriptions.

Annual billing is upfront with a discount.

Upgrade immediately after successful payment with transparent adjustments.

Downgrade at the end of the paid period.

Cancellation at any time stops renewal but preserves paid access until the period ends.

## 5. Failed renewal

Seven-day grace period.

Paid features remain active during grace.

Send reminders and support payment retry.

After seven unpaid days, move to Free while preserving data.

Voluntary cancellation follows its separate end-of-period rule.

## 6. Downgrade

If limits are exceeded, do not delete excess storefronts.

Owner chooses the active storefronts.

Others remain preserved but paused.

Existing orders, refunds and disputes remain manageable.

Upgrading can reactivate storefronts.

Give advance notice.

## 7. Subscription refunds and invoices

Support duplicate-payment correction, billing-error correction, confirmed excess refunds, reasonable accidental-purchase review and exceptional human-reviewed refunds.

Voluntary cancellation does not automatically refund unused time.

Generate invoices/receipts with legal identity, billing details, unique number, plan, period, currency, itemised tax and discounts, payment reference, date and status.

Provide PDF download.

## 8. Billing profiles and permissions

Separate owner identity from each legal business billing identity.

Keep independent billing histories.

Only Business Owners can purchase, upgrade, downgrade or cancel.

Trusted administrators may receive view-only billing access where authorised.

Sensitive billing actions require verification and audit.

---

# PART Q — VERIFICATION AND MARKETPLACE TRUST

Implement automated and human business verification.

States:

- Not submitted.
- Pending.
- Approved.
- Rejected.
- More information required.
- Suspended.

Support document completeness and consistency checks, appropriate official-source checks and human review for high-risk or unclear cases.

High-impact rejection and permanent suspension must not rely solely on automated decisions.

Support renewal when documents expire or material details change.

## Verification badges

Support:

- Identity verified.
- Business verified.
- Fully verified seller.

Fully verified seller requires approved payment-provider onboarding.

Badges cannot be purchased.

Public verification profiles may display business name, badge meaning, category, country, verification date, eligibility to accept online orders and trust indicators.

Never display IDs, registration documents, personal addresses or settlement details.

## Seller performance

Support:

- Fulfilment rate.
- Cancellation rate.
- Response time.
- On-time delivery.
- Customer satisfaction.

Use appropriate periods and minimum samples.

New sellers must not receive misleading percentages.

## Complaints and appeals

Three stages:

1. Seller resolution.
2. ELAN intervention.
3. Specialised review for serious payment disputes, fraud, repeated misconduct or unresolved financial obligations.

Both parties can submit evidence.

Document decisions and allow eligible appeals.

Support these proposed service targets:

- General product complaint: 48 hours.
- Delivery or collection: 24 hours.
- Missing or incorrect order: 24 hours.
- Refund or return: 48 hours.
- Serious safety or suspected fraud: immediate ELAN escalation.

Missed deadlines trigger escalation, not automatic guilt.

Provide notice, proportionate restrictions, response and appeals.

---

# PART R — CRM, MARKETING AND CUSTOMER ENGAGEMENT

First-production-release capabilities:

## CRM

- Business-specific customer profiles.
- Purchase history.
- Notes.
- Repeat-purchase insights.
- Segmentation.
- Consent and privacy information.

## Campaigns

Campaign management and analytics.

## Abandoned baskets

WhatsApp/SMS recovery where consent and rules allow.

Implement frequency caps, opt-out and conversion tracking.

## AI-assisted marketing

Assist with product descriptions, captions, campaign ideas and content improvement.

Business Owner reviews content before publishing or sending.

Autonomous AI marketing is deferred.

## Referrals and affiliates

Support tracked links, codes, rewards, commissions, conversion tracking, payout tracking and fraud prevention.

## Loyalty

Business-specific points, thresholds, tiers, repeat discounts and exclusive offers.

No cross-business loyalty.

## Gift cards and store credit

Support issue, sale, redemption, returns-related store credit, balances, transaction histories and fraud safeguards.

Keep balances separate by legal business.

---

# PART S — FINANCIAL MANAGEMENT AND REPORTING

Business Owners receive private analytics.

Platform Administrators do not routinely access private financial information.

## Analytics

Support:

- Storefront visits.
- Product views.
- Search activity.
- Conversion.
- Sales.
- Top products.
- Traffic sources.

Support per-storefront, per-business and consolidated owner reports, while retaining separate legal-business records.

## Financial reports

Support:

- Sales.
- Expenses.
- Estimated profit.
- Taxes.
- Payments.
- Refunds.
- Outstanding amounts.
- PDF, Excel and CSV exports.

Manual expenses remain distinct from verified transactions.

## Financial integrity

Distinguish:

- Order value.
- Amount paid.
- Outstanding amount.
- Refunds.
- Delivery.
- Discounts.
- Taxes.
- Provider fees.
- ELAN fees.
- Gross revenue.
- Net settlement.
- COGS.
- Estimated profit.

All reports must reconcile to underlying order, payment, refund and settlement records.

---

# PART T — WHATSAPP AND EXTERNAL INTEGRATIONS

## WhatsApp-first commerce

WhatsApp is a primary commerce channel.

Support:

- Permanent storefront links.
- Individual product links.
- Product and storefront sharing.
- Click-to-chat.
- Business connection where supported.
- Enquiries.
- Order initiation and updates.
- Transactional notifications.
- Consent-aware messaging.

The primary shopping interface is the ELAN storefront, not necessarily a chatbot inside WhatsApp.

Research and validate official WhatsApp Business Platform capabilities, pricing, templates, opt-in, policies and limitations.

## External integrations

Build controlled integration capabilities for:

- Payments.
- Kenyan couriers.
- WhatsApp.
- Accounting where practical.
- POS and inventory integrations progressively.

Owners control their own integrations.

Require explicit authorisation, scoped permissions, revocation and audit.

## Developer API

Public Developer API, webhooks, developer portal and sandbox are future capabilities, excluded from the first production release.

Keep the architecture integration-ready.

---

# PART U — LOCALIZATION, ACCESSIBILITY AND PRIVACY

Initial configuration:

- Kenya-first.
- English.
- KES.
- EAT (UTC+3).

Store timestamps in UTC and display in relevant local time.

Support future internationalisation and multi-currency capability.

Build a responsive, mobile-first web/PWA experience.

Native Android and iOS apps are deferred.

Target WCAG 2.2 AA.

Privacy requirements include access, correction, export and deletion processes subject to applicable retention requirements.

ELAN must not sell private business data.

Anonymised aggregate data may be used for improvement with appropriate safeguards.

---

# PART V — SECURITY AND OPERATIONS

Implement:

- Encryption in transit and at rest.
- Secure authentication.
- Two-factor authentication.
- Strict tenant isolation.
- RBAC.
- Least privilege.
- Secure sessions.
- Audit trails.
- Rate limiting.
- Input validation.
- Secure file uploads.
- Backups.
- Monitoring.
- Incident response.

Audit business, storefront, product, inventory, order, payment, refund, subscription, team, administrative and security events.

Audit records must include actor, action, resource, timestamp, business context and outcome, with append-only protections.

Implement encrypted and separated backups and regularly tested restoration.

Target 99.9% monthly uptime, excluding clearly defined maintenance.

Provide a public status page with incident history.

Define RTO and RPO during architecture and operational planning.

---

# PART W — DEFERRED FEATURES

Do not include the following in the first production release unless separately authorised:

- Visual product search.
- In-platform customer-to-seller messaging.
- Public Developer API and webhooks.
- Developer portal and sandbox.
- Supplier/purchasing management.
- Wholesale/B2B.
- Manufacturing.
- Rental/hire management.
- Recurring customer orders.
- Advanced autonomous AI.
- Native Android and iOS applications.

Do not confuse deferred features with missing requirements.

---

# PART X — TECHNICAL ARCHITECTURE AND ENGINEERING

The product requirements are approved. The detailed technical stack and architecture must now be designed.

## 1. Architecture direction

Use a modular monolith as the initial architectural direction unless strong evidence justifies an alternative.

Do not prematurely introduce microservices.

The platform should have clear bounded modules and interfaces.

Keep payment providers, courier services, messaging and external integrations behind controlled adapters.

## 2. Database

Select a production-grade relational database suitable for transactional commerce and strict data isolation.

Design:

- Legal business ownership.
- Memberships and roles.
- Storefronts.
- Branches.
- Products.
- Variants.
- SKUs and barcodes.
- Inventory.
- Stock movements.
- Reservations.
- Batches.
- Orders.
- Checkout.
- Payments.
- Settlements.
- Refunds.
- Subscriptions.
- CRM.
- Reviews.
- Promotions.
- Gift cards.
- Loyalty.
- Audit events.
- Integrations.

Enforce tenant ownership using appropriate database constraints, composite relationships and transaction boundaries.

Do not rely only on application-level filtering.

Evaluate database row-level security where appropriate.

## 3. API

Design versioned APIs with:

- Validation.
- Consistent errors.
- Authentication.
- Authorization.
- Rate limiting.
- Pagination.
- Idempotency for sensitive operations.
- OpenAPI documentation.

## 4. Frontend

Build responsive, accessible customer, business-owner and platform-administrator experiences.

Keep their permissions and environments separate.

Use reusable components and consistent design systems.

## 5. Background processing

Design reliable background jobs for:

- Notifications.
- Payment reconciliation.
- Settlement updates.
- Subscription renewal.
- Expiry alerts.
- Abandoned baskets.
- Imports.
- Exports.
- Scheduled publishing.
- Courier updates.

Jobs must be retryable and idempotent where appropriate.

## 6. Observability

Implement:

- Structured logs.
- Metrics.
- Error tracking.
- Health checks.
- Operational alerts.
- Audit trails.
- Correlation IDs.

Do not log passwords, OTPs, tokens, payment secrets or unnecessary personal data.

## 7. Architecture decision records

For major technical choices, record:

- Decision.
- Context.
- Alternatives.
- Trade-offs.
- Security implications.
- Cost implications.
- Reversibility.
- Approval status.

Recommend a suitable technology stack and explain why it meets ELAN's requirements.

Do not assume a technology is approved merely because it is familiar.

---

# PART Y — DEVELOPMENT PHASES

Build ELAN in the following order.

## Phase 0 — Repository and architecture foundation

Tasks:

1. Inspect the repository and establish its actual state.
2. If no project exists, initialise a clean project structure.
3. Recommend the technology stack.
4. Produce the architecture overview.
5. Define bounded modules.
6. Design tenant isolation.
7. Establish coding standards.
8. Establish environment configuration.
9. Establish CI and testing foundations.
10. Create the initial database and migration strategy.
11. Create architectural decision records.

**Deliverables:** Architecture baseline, repository foundation, initial tests, development instructions and implementation roadmap.

Do not delay the project with endless planning. Complete the foundational decisions and begin implementation.

## Phase 1 — Core platform foundation

Build:

- Account management.
- Authentication.
- Customer OTP.
- Business Owner authentication.
- Two-factor authentication.
- Legal business entities.
- Memberships.
- Roles and permissions.
- Business isolation.
- Storefront ownership.
- Branch foundation.
- Platform Administrator environment.
- Audit infrastructure.
- Verification foundation.

**Critical acceptance criterion:** prove that users from one legal business cannot access another legal business's data, including through direct API requests.

## Phase 2 — Storefront and catalogue

Build:

- Storefront builder.
- Storefront lifecycle.
- Product management.
- Variants.
- Images.
- Categories.
- SKUs.
- Barcodes.
- Product imports.
- Bulk editing.
- Product templates.
- Product moderation.
- Product publication controls.
- Product compliance foundation.
- Search and marketplace foundation.

## Phase 3 — Inventory

Build:

- Stock levels.
- Movements.
- Reservations.
- Available-to-sell.
- Low-stock alerts.
- Shared inventory.
- Separate inventory.
- Branch stock.
- Transfers.
- Physical counts.
- Adjustments.
- Returns.
- Damage and expiry.
- Batch tracking.
- Bundles.
- Pre-orders and backorders.
- WAC and FIFO.
- Inventory reports.

Test concurrent orders and stock adjustments thoroughly.

## Phase 4 — Checkout, orders and payments

Build:

- Customer basket.
- Multi-seller checkout.
- Parent checkout and seller orders.
- Order lifecycle.
- Independent seller payment state.
- Payment abstraction.
- Payment attempts.
- Idempotency.
- Test payment adapter.
- Payment callback handling.
- Reconciliation framework.
- Refund workflow.
- Settlement records.
- Fee calculation.
- Payment onboarding state.

Do not activate a live provider until Kenyan capabilities and contractual/legal requirements are validated.

## Phase 5 — Fulfilment and POS

Build:

- Delivery configuration.
- Collection.
- Fulfilment workflow.
- Courier integration interfaces.
- Tracking.
- Proof of delivery.
- Physical POS.
- Cash handling.
- Physical payment support.
- Inventory synchronisation.
- Branch reporting.

## Phase 6 — Subscriptions and financial management

Build:

- Subscription plans.
- Billing.
- Renewals.
- Grace period.
- Downgrades.
- Plan limits.
- Subscription invoices.
- Transaction fees.
- Business financial reports.
- Sales and expenses.
- Reconciliation.
- Exports.

Do not invent plan prices or transaction percentages.

Use configurable commercial settings awaiting owner approval.

## Phase 7 — CRM, marketplace growth and engagement

Build:

- CRM.
- Customer segmentation.
- Campaigns.
- AI-assisted marketing.
- Abandoned-basket recovery.
- Referrals.
- Affiliates.
- Loyalty.
- Gift cards.
- Store credit.
- Recommendations.
- Product comparison.
- Q&A.
- Reviews.
- Seller trust indicators.
- Sponsored placements.
- WhatsApp integration.

## Phase 8 — Platform administration and production hardening

Complete:

- Platform administration.
- Verification workflows.
- Complaints.
- Appeals.
- Moderation.
- Security hardening.
- Performance testing.
- Tenant-isolation testing.
- Backup and recovery.
- Monitoring.
- Deployment.
- Documentation.
- Operational readiness.

---

# PART Z — TESTING AND ACCEPTANCE REQUIREMENTS

Testing is mandatory throughout development.

## 1. Unit tests

Test business rules, calculations, validations, state transitions and permissions.

## 2. Integration tests

Test database operations, API workflows, transactions, background jobs and external adapter behaviour.

## 3. End-to-end tests

Test complete customer, Business Owner and Platform Administrator journeys.

## 4. Tenant isolation tests

Attempt unauthorised access using:

- Direct object IDs.
- Modified request parameters.
- Different business memberships.
- Different storefronts.
- Cross-business checkout references.
- Financial report endpoints.
- Inventory and payment endpoints.

All unauthorised cross-tenant access must be denied.

## 5. Financial integrity tests

Test:

- Duplicate callbacks.
- Delayed callbacks.
- Payment retries.
- Duplicate charges.
- Partial seller payment failures.
- Refunds.
- Chargebacks.
- Settlement reconciliation.
- Fee calculations.
- Separate legal-business balances.

## 6. Inventory concurrency tests

Test:

- Simultaneous orders.
- Shared stock across storefronts.
- Reservations.
- Reservation expiry.
- Cancellation.
- Refund returns.
- Branch transfers.
- Physical stock adjustments.

## 7. Security tests

Test authentication, authorization, session revocation, rate limiting, file uploads, injection, access control and sensitive operations.

## 8. Performance and reliability

Test expected growth, database load, background jobs, failure recovery and critical workflows.

## 9. Acceptance evidence

For every phase, provide:

- Implemented scope.
- Files and modules changed.
- Migrations.
- Tests executed.
- Actual test results.
- Known limitations.
- Security considerations.
- Acceptance criteria results.
- Outstanding risks.

Do not claim a phase is complete if critical tests are missing or failing.

---

# PART AA — DOCUMENTATION REQUIREMENTS

Maintain project documentation throughout development.

At minimum:

1. Product requirements.
2. Architecture overview.
3. Architecture decision records.
4. Database schema documentation.
5. Tenant-isolation model.
6. API documentation.
7. Authentication and authorization model.
8. Payment and settlement design.
9. Inventory design.
10. Order lifecycle.
11. Integration documentation.
12. Environment setup.
13. Testing instructions.
14. Deployment instructions.
15. Backup and recovery.
16. Security procedures.
17. Operational runbooks.
18. Release notes.

Keep documentation consistent with actual code.

---

# PART AB — IMMEDIATE INSTRUCTIONS

Begin with Phase 0 and continue into the first implementation phase.

Your first assignment is:

1. Inspect the actual repository and report its current state.
2. Establish whether it is empty or contains existing work.
3. Recommend the technical stack and justify the selection.
4. Produce the complete architecture baseline.
5. Design the multi-business tenant-isolation model.
6. Establish the database and migration approach.
7. Create the project foundation.
8. Implement the first vertical slice: authentication, legal business ownership, memberships and enforced tenant isolation.
9. Add automated tests demonstrating the isolation guarantees.
10. Report exactly what was implemented and what remains.

Do not spend the entire assignment producing plans without creating a working foundation.

Where a technical choice is reversible and clearly supports the approved requirements, make a professional recommendation, document it and proceed.

Where a decision affects legal obligations, payment custody, financial ownership or an irreversible business rule, stop before implementing that decision and report the issue.

Payment-provider uncertainty must not prevent development of the payment abstraction, payment lifecycle, test adapter, order separation and reconciliation framework.

Do not use live payment credentials or process real money during this initial development phase.

# PART AC — FINAL GOVERNANCE

The ELAN Product Owner is the authority for product decisions.

The coding agent is responsible for engineering recommendations, implementation and technical evidence.

The agent must not:

- Reopen approved product decisions without new evidence.
- Invent subscription prices or transaction fees.
- Select a live payment provider without validation.
- Treat draft legislation as current law.
- Mix data between legal businesses.
- Expose private business operations to routine platform administration.
- Implement online Cash on Delivery.
- Claim untested integrations work.
- Delete required historical records.
- Claim completion without test evidence.
- Deploy to production without explicit authorisation.

The agent must provide concise, evidence-based progress reports and identify blockers early.

**The objective is to build ELAN as a complete, secure, commercially viable and production-grade commerce platform, preserving every approved requirement in this specification.**

Begin Phase 0 and the first implementation phase now.