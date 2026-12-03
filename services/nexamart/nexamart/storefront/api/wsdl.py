"""WSDL 1.1 documents of the supplier SOAP services, served at ``/soap/<service>?wsdl``.

InventoryService has a SOAP 1.1 and a SOAP 1.2 binding; ReplenishmentService (WS-Security) has a SOAP 1.1 binding.
"""
from __future__ import annotations

INV = "urn:nexamart:supplier:inventory:2024"
REP = "urn:nexamart:supplier:replenishment:2024"
EXT = "urn:nexamart:supplier:ext:2024"

_PRODUCT = ('<xs:complexType name="Product"><xs:sequence><xs:element name="sku" type="xs:string"/>'
            '<xs:element name="name" type="xs:string"/><xs:element name="brand" type="xs:string" minOccurs="0"/>'
            '<xs:element name="price" type="xs:decimal" minOccurs="0"/></xs:sequence></xs:complexType>')

INVENTORY_TYPES = f"""
    <xs:schema targetNamespace="{INV}" elementFormDefault="qualified">
      <xs:simpleType name="CategorySlug">
        <xs:restriction base="xs:string"><xs:pattern value="[a-z-]{{1,40}}"/></xs:restriction>
      </xs:simpleType>
      <xs:complexType name="PriceRange">
        <xs:sequence>
          <xs:element name="min" type="xs:decimal" minOccurs="0"/>
          <xs:element name="max" type="xs:decimal"/>
        </xs:sequence>
      </xs:complexType>
      <xs:complexType name="ProductCriteria">
        <xs:sequence>
          <xs:element name="category" type="tns:CategorySlug" minOccurs="0"/>
          <xs:element name="priceRange" type="tns:PriceRange"/>
        </xs:sequence>
      </xs:complexType>
      <xs:complexType name="StockLine">
        <xs:sequence>
          <xs:element name="storeCode" type="xs:string"/><xs:element name="store" type="xs:string"/>
          <xs:element name="sku" type="xs:string"/><xs:element name="quantity" type="xs:int"/>
        </xs:sequence>
      </xs:complexType>
      {_PRODUCT}
      <xs:element name="GetStoreStock"><xs:complexType><xs:sequence>
        <xs:element name="storeCode" type="xs:string"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="GetStoreStockResponse"><xs:complexType><xs:sequence>
        <xs:element name="line" type="tns:StockLine" minOccurs="0" maxOccurs="unbounded"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="Search"><xs:complexType><xs:sequence>
        <xs:element name="term" type="xs:string"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="SearchResponse"><xs:complexType><xs:sequence>
        <xs:element name="product" type="tns:Product" minOccurs="0" maxOccurs="unbounded"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="ListCatalogue"><xs:complexType><xs:sequence>
        <xs:element name="category" type="tns:CategorySlug"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="ListCatalogueResponse"><xs:complexType><xs:sequence>
        <xs:element name="product" minOccurs="0" maxOccurs="unbounded"><xs:complexType><xs:sequence>
          <xs:element name="id" type="xs:int"/><xs:element name="sku" type="xs:string"/>
          <xs:element name="name" type="xs:string"/><xs:element name="price" type="xs:decimal"/>
        </xs:sequence></xs:complexType></xs:element>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="FindProducts"><xs:complexType><xs:sequence>
        <xs:element name="criteria" type="tns:ProductCriteria"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="FindProductsResponse"><xs:complexType><xs:sequence>
        <xs:element name="product" type="tns:Product" minOccurs="0" maxOccurs="unbounded"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="CheckAvailability"><xs:complexType><xs:sequence>
        <xs:element name="sku" type="xs:string"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="CheckAvailabilityResponse"><xs:complexType><xs:sequence>
        <xs:element name="sku" type="xs:string"/><xs:element name="available" type="xs:boolean"/>
      </xs:sequence></xs:complexType></xs:element>
    </xs:schema>"""

REPLENISHMENT_TYPES = f"""
    <xs:schema targetNamespace="{EXT}" elementFormDefault="qualified">
      <xs:element name="trackingRef" type="xs:string">
        <xs:annotation><xs:documentation>Carrier tracking reference (extension, schema 2024). NexaMart subscribes to
          the carrier's updates for it after the shipment is confirmed.</xs:documentation></xs:annotation>
      </xs:element>
    </xs:schema>
    <xs:schema targetNamespace="{REP}" elementFormDefault="qualified">
      <xs:import namespace="{EXT}"/>
      <xs:element name="GetReplenishmentPlan"><xs:complexType><xs:sequence>
        <xs:element name="storeCode" type="xs:string"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="GetReplenishmentPlanResponse"><xs:complexType><xs:sequence>
        <xs:element name="line" minOccurs="0" maxOccurs="unbounded"><xs:complexType><xs:sequence>
          <xs:element name="sku" type="xs:string"/><xs:element name="name" type="xs:string"/>
          <xs:element name="quantity" type="xs:int"/><xs:element name="reorderPoint" type="xs:int"/>
        </xs:sequence></xs:complexType></xs:element>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="ConfirmShipment"><xs:complexType><xs:sequence>
        <xs:element name="poNumber" type="xs:string"/><xs:element name="storeCode" type="xs:string"/>
        <xs:element name="sku" type="xs:string"/><xs:element name="quantity" type="xs:int"/>
        <xs:element ref="ext:trackingRef" minOccurs="0"/>
      </xs:sequence></xs:complexType></xs:element>
      <xs:element name="ConfirmShipmentResponse"><xs:complexType><xs:sequence>
        <xs:element name="status" type="xs:string"/><xs:element name="poNumber" type="xs:string"/>
        <xs:element name="trackingSubscribed" type="xs:boolean"/>
      </xs:sequence></xs:complexType></xs:element>
    </xs:schema>"""

INVENTORY_OPS = [  # (operation, input element, output element, documentation)
    ("GetStoreStock", "GetStoreStock", "GetStoreStockResponse", "Stock of every product in one public store."),
    ("Search", "Search", "SearchResponse", "Search the current catalogue by product name."),
    ("SearchArchive", "Search", "SearchResponse",
     "Search the catalogue archive (legacy). Same message as Search; selected by its SOAPAction."),
    ("ListCatalogue", "ListCatalogue", "ListCatalogueResponse", "Released products of one category."),
    ("FindProducts", "FindProducts", "FindProductsResponse", "Products by category and price range."),
    ("CheckAvailability", "CheckAvailability", "CheckAvailabilityResponse",
     "Is a SKU in stock in any public store? Called by partner storefront widgets through the partner gateway."),
]
REPLENISHMENT_OPS = [
    ("GetReplenishmentPlan", "GetReplenishmentPlan", "GetReplenishmentPlanResponse",
     "Lines at or below their reorder point in one store."),
    ("ConfirmShipment", "ConfirmShipment", "ConfirmShipmentResponse",
     "Confirm a purchase-order shipment. Add ext:trackingRef (extension namespace) to subscribe to carrier updates."),
]


def _document(name: str, ns: str, types: str, ops: list, location: str, soap12: bool, doc: str) -> str:
    messages = "".join(
        f'\n  <wsdl:message name="{op}Request"><wsdl:part name="parameters" element="tns:{inp}"/></wsdl:message>'
        f'\n  <wsdl:message name="{op}Response"><wsdl:part name="parameters" element="tns:{out}"/></wsdl:message>'
        for op, inp, out, _ in ops)
    port_ops = "".join(
        f'\n    <wsdl:operation name="{op}"><wsdl:documentation>{d}</wsdl:documentation>'
        f'<wsdl:input message="tns:{op}Request"/><wsdl:output message="tns:{op}Response"/></wsdl:operation>'
        for op, _, _, d in ops)

    def binding(prefix: str, bname: str) -> str:
        bops = "".join(
            f'\n    <wsdl:operation name="{op}"><{prefix}:operation soapAction="{ns}#{op}" style="document"/>'
            f'<wsdl:input><{prefix}:body use="literal"/></wsdl:input>'
            f'<wsdl:output><{prefix}:body use="literal"/></wsdl:output></wsdl:operation>'
            for op, _, _, _ in ops)
        return (f'\n  <wsdl:binding name="{bname}" type="tns:{name}Port">'
                f'\n    <{prefix}:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>'
                f'{bops}\n  </wsdl:binding>')

    bindings = binding("soap", f"{name}Soap") + (binding("soap12", f"{name}Soap12") if soap12 else "")
    ports = f'\n    <wsdl:port name="{name}Soap" binding="tns:{name}Soap"><soap:address location="{location}"/></wsdl:port>'
    if soap12:
        ports += (f'\n    <wsdl:port name="{name}Soap12" binding="tns:{name}Soap12">'
                  f'<soap12:address location="{location}"/></wsdl:port>')
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions name="{name}" targetNamespace="{ns}"
  xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" xmlns:xs="http://www.w3.org/2001/XMLSchema"
  xmlns:tns="{ns}" xmlns:ext="{EXT}">
  <wsdl:documentation>{doc}</wsdl:documentation>
  <wsdl:types>{types}
  </wsdl:types>{messages}
  <wsdl:portType name="{name}Port">{port_ops}
  </wsdl:portType>{bindings}
  <wsdl:service name="{name}">{ports}
  </wsdl:service>
</wsdl:definitions>
"""


def inventory(location: str) -> str:
    return _document("InventoryService", INV, INVENTORY_TYPES, INVENTORY_OPS, location, True,
                     "NexaMart supplier inventory sync: stock, catalogue and availability for partner systems. "
                     "SOAP 1.1 (text/xml, SOAPAction header) and SOAP 1.2 (application/soap+xml, action parameter).")


def replenishment(location: str) -> str:
    return _document("ReplenishmentService", REP, REPLENISHMENT_TYPES, REPLENISHMENT_OPS, location, False,
                     "NexaMart replenishment for suppliers. Every request carries a WS-Security UsernameToken "
                     "(OASIS WSS 1.0 UsernameToken Profile) in the SOAP header: PasswordText or PasswordDigest, and "
                     "a base64 Nonce that may be used only once.")
