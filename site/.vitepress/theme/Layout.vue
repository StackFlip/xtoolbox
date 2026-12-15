<script setup lang="ts">
import DefaultTheme from 'vitepress/theme'

const { Layout } = DefaultTheme
</script>

<template>
  <Layout>
    <template #nav-bar-title-after>
      <span class="xt-nav-tld">.dev</span>
    </template>
  </Layout>
</template>
