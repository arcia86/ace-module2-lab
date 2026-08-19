/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function decodeAllEscapes (str: string): string {
  try {
    return str
      .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\([0-7]{1,3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)))
      .replace(/\\(.)/g, '$1')
  } catch (err) {
    return str
  }
}

function isMalicious (input: string): boolean {
  if (!input || typeof input !== 'string') {
    return false
  }

  const decoded = decodeAllEscapes(input)
  const spaceFree = decoded.toLowerCase().replace(/\s+/g, '')

  if (/\\u|\\x|\\[0-9]/i.test(spaceFree)) {
    return true
  }

  if (spaceFree.includes('`')) {
    return true
  }

  if (spaceFree.includes('=>')) {
    return true
  }

  if (spaceFree.includes('+') && (spaceFree.includes("'") || spaceFree.includes('"'))) {
    return true
  }

  const blockedKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'global',
    'globalthis',
    'require',
    'import',
    'function',
    'eval',
    'exec',
    'spawn',
    'child_process',
    'mainmodule',
    'fromcharcode',
    'fromcodepoint',
    'atob',
    'btoa',
    'concat',
    'repeat',
    'replace',
    'slice',
    'substr',
    'substring',
    'split',
    'join',
    'reverse',
    'reflect',
    'proxy',
    'defineproperty',
    'getprototypeof',
    'getownproperty',
    'this',
    'self',
    'window',
    'arguments',
    'caller',
    'callee',
    'let',
    'const',
    'var',
    'match',
    'search',
    'padstart',
    'padend',
    'reduce',
    'fold',
    'flat',
    'flatmap',
    'foreach',
    'some',
    'every',
    'find',
    'findindex',
    'fill',
    'copywithin',
    'indexof',
    'lastindexof',
    'includes',
    'tostring',
    'tolocalestring',
    'valueof'
  ]

  const regex = new RegExp(`\\b(${blockedKeywords.join('|')})\\b`, 'i')
  if (regex.test(decoded)) {
    return true
  }

  return false
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        const orderLinesDataStr = typeof orderLinesData === 'string' ? orderLinesData : JSON.stringify(orderLinesData)
        if (isMalicious(orderLinesDataStr)) {
          throw new Error('Blocked malicious payload')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
