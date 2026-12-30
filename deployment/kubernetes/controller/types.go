package main

// The custom resource WafPolicy (waf.aerish.com/v1alpha1): protection settings for the
// hosts of an Ingress, in the same words the Console uses in sites.json.

import (
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	groupName       = "waf.aerish.com"
	conditionAccept = "Accepted"
)

var policyVersion = schema.GroupVersion{Group: groupName, Version: "v1alpha1"}

type WafPolicy struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata,omitempty"`
	Spec            WafPolicySpec   `json:"spec"`
	Status          WafPolicyStatus `json:"status,omitempty"`
}

type WafPolicySpec struct {
	// TargetRefs are the Ingresses, HTTPRoutes, GRPCRoutes and Gateways this policy is for, in
	// its own namespace. Empty = none.
	TargetRefs []TargetRef `json:"targetRefs,omitempty"`
	// Settings has the fields of a site in the Console; the schema is in the CRD.
	Settings runtime.RawExtension `json:"settings,omitempty"`
	// Auth and CORS count for every path of the targets (access.go).
	Auth *PolicyAuth `json:"auth,omitempty"`
	CORS *PolicyCORS `json:"cors,omitempty"`
}

type TargetRef struct {
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
}

type WafPolicyStatus struct {
	Conditions []meta.Condition `json:"conditions,omitempty"`
}

type WafPolicyList struct {
	meta.TypeMeta `json:",inline"`
	meta.ListMeta `json:"metadata,omitempty"`
	Items         []WafPolicy `json:"items"`
}

func (p *WafPolicy) DeepCopyObject() runtime.Object {
	out := *p
	out.ObjectMeta = *p.ObjectMeta.DeepCopy()
	out.Spec.TargetRefs = append([]TargetRef(nil), p.Spec.TargetRefs...)
	out.Spec.Settings = *p.Spec.Settings.DeepCopy()
	out.Spec.Auth, out.Spec.CORS = p.Spec.Auth.deepCopy(), p.Spec.CORS.deepCopy()
	out.Status.Conditions = nil
	for _, c := range p.Status.Conditions {
		out.Status.Conditions = append(out.Status.Conditions, *c.DeepCopy())
	}
	return &out
}

func (l *WafPolicyList) DeepCopyObject() runtime.Object {
	out := *l
	out.ListMeta = *l.ListMeta.DeepCopy()
	out.Items = nil
	for i := range l.Items {
		out.Items = append(out.Items, *l.Items[i].DeepCopyObject().(*WafPolicy))
	}
	return &out
}

func newScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	if err := clientscheme.AddToScheme(s); err != nil {
		panic(err)
	}
	addGatewayTypes(s)
	s.AddKnownTypes(policyVersion, &WafPolicy{}, &WafPolicyList{})
	meta.AddToGroupVersion(s, policyVersion)
	return s
}

// ---- What the engine reads (sites.json) ------------------------------------------------

type engineOrigin struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   string `json:"port"`
}

type engineOriginOptions struct {
	HostHeader      string `json:"host_header"`
	ResponseTimeout *int   `json:"response_timeout,omitempty"`
	ConnectTimeout  int    `json:"connect_timeout,omitempty"`
	TLSVerify       *bool  `json:"tls_verify,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	CAPem           string `json:"ca_pem,omitempty"`
	CAOnly          bool   `json:"ca_only,omitempty"` // the public authorities do not count
}

type engineRoute struct {
	Match         string              `json:"match"`
	Path          string              `json:"path"`
	Origins       []engineOrigin      `json:"origins,omitempty"`
	OriginOptions engineOriginOptions `json:"origin_options"`
	ReplacePrefix *string             `json:"replace_prefix,omitempty"`
	Rewrite       string              `json:"rewrite,omitempty"`
	AllowIPs      []string            `json:"allow_ips,omitempty"`
	BlockIPs      []string            `json:"block_ips,omitempty"`

	When            *engineCondition `json:"when,omitempty"`
	RewritePath     *string          `json:"rewrite_path,omitempty"`
	RewriteHost     string           `json:"rewrite_host,omitempty"`
	Redirect        *engineRedirect  `json:"redirect,omitempty"`
	RequestHeaders  *engineHeaders   `json:"request_headers,omitempty"`
	ResponseHeaders *engineHeaders   `json:"response_headers,omitempty"`
	CORS            *engineCORS      `json:"cors,omitempty"`
	Auth            *engineAuth      `json:"auth,omitempty"`
	Backends        []engineBackend  `json:"backends,omitempty"` // in place of origins
	GRPC            bool             `json:"grpc,omitempty"`
	Sticky          *engineSticky    `json:"sticky,omitempty"` // nil = as the host (WafPolicy)

	from     client.Object
	distance int    // how much wider the name in the object is than the host (Gateway API)
	rank     int    // length of the path as written, for the order
	first    [4]int // more conditions go first: method, headers, query, anything else
	seq      int    // the older one goes first

	written string // type and path as in the Ingress, for its canary (canary.go)
}

// engineSticky keeps a visitor with one pod, by a cookie.
type engineSticky struct {
	Mode string `json:"mode"` // off | cookie
}

type engineCondition struct {
	Secure  *bool         `json:"secure,omitempty"`
	Methods []string      `json:"methods,omitempty"`
	Headers []engineMatch `json:"headers,omitempty"`
	Query   []engineMatch `json:"query,omitempty"`
	Cookies []engineMatch `json:"cookies,omitempty"`
}

type engineMatch struct {
	Name  string `json:"name"`
	Match string `json:"match,omitempty"` // exact | regex
	Value string `json:"value"`
}

type engineRedirect struct {
	Scheme        string  `json:"scheme,omitempty"`
	Host          string  `json:"host,omitempty"`
	Port          int     `json:"port,omitempty"`
	Status        int     `json:"status,omitempty"`
	Path          *string `json:"path,omitempty"`
	ReplacePrefix *string `json:"replace_prefix,omitempty"`
}

type engineHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type engineHeaders struct {
	Set    []engineHeader `json:"set,omitempty"`
	Add    []engineHeader `json:"add,omitempty"`
	Remove []string       `json:"remove,omitempty"`
}

type engineCORS struct {
	Origins     []string `json:"origins"`
	Methods     []string `json:"methods,omitempty"`
	Headers     []string `json:"headers,omitempty"`
	Expose      []string `json:"expose,omitempty"`
	Credentials bool     `json:"credentials,omitempty"`
	MaxAge      *int     `json:"max_age,omitempty"`
}

type engineAuth struct {
	Basic    *engineBasic        `json:"basic,omitempty"`
	External *engineExternalAuth `json:"external,omitempty"`
	Any      bool                `json:"any,omitempty"`
	Closed   string              `json:"closed,omitempty"`
}

type engineBasic struct {
	Realm string       `json:"realm,omitempty"`
	Users []engineUser `json:"users"`
}

type engineUser struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
}

type engineExternalAuth struct {
	URL             string   `json:"url"`
	Signin          string   `json:"signin,omitempty"`
	SigninParam     string   `json:"signin_param,omitempty"`
	Method          string   `json:"method,omitempty"`
	RequestHeaders  []string `json:"request_headers,omitempty"`
	ResponseHeaders []string `json:"response_headers,omitempty"`
	AlwaysSetCookie bool     `json:"always_set_cookie,omitempty"`
	Timeout         int      `json:"timeout,omitempty"`
	TLSVerify       *bool    `json:"tls_verify,omitempty"`
}

type engineBackend struct {
	Weight          int                 `json:"weight"`
	Origins         []engineOrigin      `json:"origins"`
	OriginOptions   engineOriginOptions `json:"origin_options"`
	RequestHeaders  *engineHeaders      `json:"request_headers,omitempty"`
	ResponseHeaders *engineHeaders      `json:"response_headers,omitempty"`
	FailStatus      int                 `json:"fail_status,omitempty"`
}
